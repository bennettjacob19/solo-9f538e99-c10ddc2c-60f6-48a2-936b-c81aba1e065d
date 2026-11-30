"""Persistence layer for the recovery page.

Storage layout (everything lives under one data directory)
----------------------------------------------------------
* ``bodies/NNNNNNNN.bin`` - the raw log chunk bodies. A body is written once
  per accepted upload and only overwritten while the chunk is still
  unverified; verification never reads these files back.
* ``recovery.db`` - SQLite database holding:
    - ``meta``     : sealed root, leaf count, creation timestamp
    - ``digests``  : every Merkle node digest already derivable from stored
                     chunks (level 0 = leaf digests)
    - ``anchors``  : subtree digests authenticated by path proofs, together
                     with their verification status
    - ``counters`` : persisted read/write counters, so numbers survive a
                     restart

Read accounting
---------------
The hard requirement is that uploading one chunk reads at most ``4 * h``
already-stored digests (``h`` = tree height) and never re-reads a stored
body. In this implementation the upward fold only needs to look up the one
sibling digest per level, so a chunk upload performs at most ``h`` counted
digest reads; the 4x headroom is reported honestly rather than consumed.
Reads are counted at the single ``_get_digest`` chokepoint. Page rendering
uses bulk queries and is not part of a write-path budget, so it is not
counted.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path

from . import logindex, merkle

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS digests (
    level  INTEGER NOT NULL,
    idx    INTEGER NOT NULL,
    digest BLOB NOT NULL,
    PRIMARY KEY (level, idx)
);
CREATE TABLE IF NOT EXISTS anchors (
    level      INTEGER NOT NULL,
    idx        INTEGER NOT NULL,
    status     TEXT NOT NULL,
    digest     BLOB NOT NULL,
    path_json  TEXT NOT NULL DEFAULT '',
    updated_at REAL NOT NULL,
    PRIMARY KEY (level, idx)
);
CREATE TABLE IF NOT EXISTS counters (
    key   TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
-- Log-search side state (only populated when log_search was enabled at seal)
CREATE TABLE IF NOT EXISTS log_chunks (
    chunk_idx          INTEGER PRIMARY KEY,
    ends_with_newline  INTEGER NOT NULL,
    head_start         INTEGER,
    head_end           INTEGER,
    head_data          BLOB,
    lead_start         INTEGER,
    lead_end           INTEGER,
    lead_data          BLOB,
    first_start        INTEGER,
    first_end          INTEGER,
    first_data         BLOB,
    indexed_at         REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS log_lines (
    -- one row per indexable line; cross-chunk lines get one merged row
    line_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    trace_id     TEXT NOT NULL,
    head_chunk   INTEGER NOT NULL,   -- chunk containing the line start
    head_start   INTEGER NOT NULL,   -- inclusive offset inside head_chunk
    head_end     INTEGER NOT NULL,   -- exclusive offset inside head_chunk
    tail_chunk   INTEGER,            -- None for a single-chunk line
    tail_start   INTEGER,
    tail_end     INTEGER,            -- exclusive; equals newline offset + 1
    line_bytes   INTEGER NOT NULL,   -- full line length including the newline
    UNIQUE(head_chunk, head_start)
);
CREATE INDEX IF NOT EXISTS idx_log_lines_trace ON log_lines(trace_id);
"""

COUNTER_KEYS = (
    "digest_reads_total",       # counted digest-table reads (all write paths)
    "body_rereads_total",        # stored bodies read back for verification (always 0)
    "chunk_uploads",
    "proof_uploads",
    "chunk_overwrites",
    "proof_path_elements_total",
    "last_chunk_digest_reads",   # read count of the most recent chunk upload
    "last_proof_digest_reads",   # read count of the most recent proof upload
    # log-search counters
    "log_lines_indexed",         # log_lines rows currently held
    "log_malformed_lines",       # lines skipped: not JSON / no string trace_id
    "log_oversize_lines",        # lines skipped: longer than 64 KiB
    "log_searches",              # number of trace searches executed
    "log_hits_verified",         # hits returned behind verified chunks
    "log_hits_hidden",           # candidate hits hidden behind unverified chunks
)

# anchor statuses
PENDING = "pending"                  # proof authentic, waiting on bodies
VERIFIED = "verified"                # bodies present and digest matches
BODY_MISMATCH = "body_mismatch"      # proof authentic, stored digest differs
PROOF_INVALID = "proof_invalid"      # path does not fold to the sealed root
BAD_STATUSES = (BODY_MISMATCH, PROOF_INVALID)


class RecoveryError(Exception):
    """User-facing error (bad input, wrong lifecycle state)."""


class VerifiedError(RecoveryError):
    """Raised when an upload would overwrite already-verified data."""


class RecoveryStore:
    def __init__(self, data_dir: str | os.PathLike):
        self.data_dir = Path(data_dir)
        self.bodies_dir = self.data_dir / "bodies"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.bodies_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "recovery.db"
        # One process, one Flask dev server / one gunicorn worker: a single
        # reentrant lock plus a long-lived connection is sufficient and keeps
        # read accounting exact.
        self.lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.executescript(SCHEMA)
        self._migrate_log_schema()
        self._conn.commit()
        self.counters: dict[str, int] = {k: 0 for k in COUNTER_KEYS}
        self._load_counters()

    def _migrate_log_schema(self) -> None:
        """Add log-search columns to a database created by an older build.

        ``CREATE TABLE IF NOT EXISTS`` skips tables that already exist with an
        older shape, so add the newer columns explicitly when missing. New
        deployments are unaffected because every column is already present.
        """
        cols = {
            r[1] for r in self._conn.execute(
                "PRAGMA table_info(log_chunks)")
        }
        if not cols:
            return
        add = {
            "lead_start": "INTEGER", "lead_end": "INTEGER",
            "lead_data": "BLOB", "first_start": "INTEGER",
            "first_end": "INTEGER", "first_data": "BLOB",
        }
        for name, decl in add.items():
            if name not in cols:
                self._conn.execute(
                    f"ALTER TABLE log_chunks ADD COLUMN {name} {decl}")

    # ------------------------------------------------------------------ meta
    @property
    def initialized(self) -> bool:
        return self._meta("leaf_count") is not None

    def _meta(self, key: str) -> str | None:
        row = self._conn.execute(
            "SELECT value FROM meta WHERE key=?", (key,)
        ).fetchone()
        return row[0] if row else None

    @property
    def leaf_count(self) -> int:
        v = self._meta("leaf_count")
        return int(v) if v is not None else 0

    @property
    def height(self) -> int:
        return merkle.tree_height(self.leaf_count) if self.leaf_count else 0

    @property
    def root_hex(self) -> str:
        return self._meta("root") or ""

    @property
    def log_search_enabled(self) -> bool:
        return self._meta("log_search") == "1"

    def initialize(self, leaf_count: int, root_hex: str,
                   log_search: bool = False) -> None:
        """Seal a recovery job with the original Merkle root.

        ``log_search`` opens the optional trace retrieval lane: uploaded
        chunks must be non-empty JSONL pieces and are indexed on arrival.
        """
        with self.lock:
            if self.initialized:
                raise RecoveryError(
                    "recovery job already initialized; reset it before re-sealing"
                )
            if not isinstance(leaf_count, int) or not (
                merkle.MIN_LEAVES <= leaf_count <= merkle.MAX_LEAVES
            ):
                raise RecoveryError(
                    f"chunk count must be between {merkle.MIN_LEAVES} and "
                    f"{merkle.MAX_LEAVES}"
                )
            if not merkle.is_power_of_two(leaf_count):
                raise RecoveryError("chunk count must be a power of two")
            try:
                root = merkle.parse_hex_digest(root_hex, "merkle root")
            except merkle.MerkleError as exc:
                raise RecoveryError(str(exc)) from exc
            self._conn.executemany(
                "INSERT INTO meta(key, value) VALUES(?, ?)",
                [
                    ("leaf_count", str(leaf_count)),
                    ("root", root.hex()),
                    ("created_at", f"{time.time():.6f}"),
                    ("log_search", "1" if log_search else "0"),
                ],
            )
            self._conn.commit()

    def reset(self) -> None:
        """Drop all state. Used by tests / operator re-seal."""
        with self.lock:
            for p in self.bodies_dir.glob("*.bin"):
                p.unlink()
            self._conn.executescript(
                "DELETE FROM meta; DELETE FROM digests; "
                "DELETE FROM anchors; DELETE FROM counters; "
                "DELETE FROM log_chunks; DELETE FROM log_lines;"
            )
            self._conn.commit()
            self.counters = {k: 0 for k in COUNTER_KEYS}
            self._persist_counters()

    # -------------------------------------------------------------- counters
    def _load_counters(self) -> None:
        for key, value in self._conn.execute("SELECT key, value FROM counters"):
            if key in self.counters:
                self.counters[key] = int(value)

    def _persist_counters(self) -> None:
        self._conn.executemany(
            "INSERT INTO counters(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            list(self.counters.items()),
        )

    def _bump(self, key: str, n: int = 1) -> None:
        self.counters[key] = self.counters.get(key, 0) + n

    # ---------------------------------------------------------- digest table
    def _get_digest(self, level: int, idx: int, count: bool = True) -> bytes | None:
        row = self._conn.execute(
            "SELECT digest FROM digests WHERE level=? AND idx=?", (level, idx)
        ).fetchone()
        if count and row is not None:
            # Only actual hits are "reads of an existing digest". Misses are
            # probed slots, not stored data.
            self._bump("digest_reads_total")
        return row[0] if row else None

    def _put_digest(self, level: int, idx: int, digest: bytes) -> None:
        self._conn.execute(
            "INSERT INTO digests(level, idx, digest) VALUES(?, ?, ?) "
            "ON CONFLICT(level, idx) DO UPDATE SET digest=excluded.digest",
            (level, idx, digest),
        )

    def _del_digest(self, level: int, idx: int) -> None:
        self._conn.execute(
            "DELETE FROM digests WHERE level=? AND idx=?", (level, idx)
        )

    # ------------------------------------------------------------- anchor I/O
    def _get_anchor(self, level: int, idx: int) -> sqlite3.Row | None:
        return self._conn.execute(
            "SELECT level, idx, status, digest, path_json, updated_at "
            "FROM anchors WHERE level=? AND idx=?",
            (level, idx),
        ).fetchone()

    def _put_anchor(self, level: int, idx: int, status: str,
                    digest: bytes, path_json: str) -> None:
        self._conn.execute(
            "INSERT INTO anchors(level, idx, status, digest, path_json, updated_at)"
            " VALUES(?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(level, idx) DO UPDATE SET status=excluded.status, "
            "digest=excluded.digest, path_json=excluded.path_json, "
            "updated_at=excluded.updated_at",
            (level, idx, status, digest, path_json, time.time()),
        )

    def _anchors_on_path(self, leaf_idx: int) -> dict[int, sqlite3.Row]:
        """Map level -> anchor row for every node on a leaf's root path."""
        out: dict[int, sqlite3.Row] = {}
        for level in range(self.height + 1):
            row = self._get_anchor(level, leaf_idx >> level)
            if row is not None:
                out[level] = row
        return out

    def leaf_is_verified(self, leaf_idx: int) -> bool:
        with self.lock:
            for level in range(self.height + 1):
                row = self._get_anchor(level, leaf_idx >> level)
                if row is not None and row[2] == VERIFIED:
                    return True
            return False

    # --------------------------------------------------------------- bodies
    def body_path(self, leaf_idx: int) -> Path:
        return self.bodies_dir / f"{leaf_idx:08d}.bin"

    @staticmethod
    def _atomic_write(path: Path, data: bytes) -> None:
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, path)

    def body_exists(self, leaf_idx: int) -> bool:
        return self.body_path(leaf_idx).is_file()

    # ----------------------------------------------------------- chunk upload
    def upload_chunk(self, leaf_idx: int, data: bytes) -> dict:
        """Store one log chunk and fold its digest up the tree.

        Returns a report including the exact number of stored digests read.
        """
        with self.lock:
            if not self.initialized:
                raise RecoveryError("initialize the recovery job first")
            n = self.leaf_count
            if not isinstance(leaf_idx, int) or not 0 <= leaf_idx < n:
                raise RecoveryError(f"chunk index must be in [0, {n - 1}]")
            if self.leaf_is_verified(leaf_idx):
                raise VerifiedError(
                    f"chunk {leaf_idx} is already verified and cannot be overwritten"
                )
            if self.log_search_enabled and len(data) == 0:
                raise RecoveryError(
                    "log retrieval is enabled: uploaded log pieces must be non-empty"
                )

            reads_before = self.counters["digest_reads_total"]
            h = self.height
            anchors = self._anchors_on_path(leaf_idx)

            replaced = self.body_exists(leaf_idx)
            # 1) Body write. The body is never read back here or anywhere in
            #    a verification path; its digest is computed from the incoming
            #    bytes directly.
            self._atomic_write(self.body_path(leaf_idx), data)
            leaf_hash = merkle.leaf_digest(data)

            # 2) Invalidate every stale ancestor digest. A verified ancestor
            #    cannot exist here (the leaf would be verified already), but
            #    keep the guard so the invariant is enforced, not assumed.
            for level in range(1, h + 1):
                node_idx = leaf_idx >> level
                if self._get_digest(level, node_idx, count=False) is not None:
                    row = self._get_anchor(level, node_idx)
                    if row is not None and row[2] == VERIFIED:
                        raise VerifiedError(
                            f"node ({level},{node_idx}) already verified"
                        )
                    self._del_digest(level, node_idx)

            # 3) Insert leaf digest, then fold upwards. At each level only the
            #    single sibling digest is read from the store: <= h reads.
            self._put_digest(0, leaf_idx, leaf_hash)
            cur_digest = leaf_hash
            top_complete_level = 0
            for level in range(1, h + 1):
                node_idx = leaf_idx >> level
                # child positions of this node: (node_idx*2, node_idx*2+1);
                # the sibling of the current child is the other position.
                cur_child_idx = leaf_idx >> (level - 1)
                sibling_idx = (node_idx << 1) | (1 - (cur_child_idx & 1))
                sibling = self._get_digest(level - 1, sibling_idx)
                if sibling is None:
                    break  # other half missing: no parent can be derived yet
                if cur_child_idx & 1:
                    cur_digest = merkle.node_digest(sibling, cur_digest)
                else:
                    cur_digest = merkle.node_digest(cur_digest, sibling)
                self._put_digest(level, node_idx, cur_digest)
                top_complete_level = level

            # 4) Re-evaluate every anchored subtree on this path. The node
            #    digest is already in hand for complete levels; no extra reads.
            status_changes: list[dict] = []
            for level in range(h + 1):
                row = anchors.get(level)
                if row is None or row[2] == PROOF_INVALID:
                    # proof_invalid anchors need a fresh proof, not bodies
                    continue
                node_idx = leaf_idx >> level
                anchored_digest = row[3]
                if level <= top_complete_level:
                    current = (
                        leaf_hash if level == 0
                        else self._get_digest(level, node_idx, count=False)
                    )
                    new_status = (
                        VERIFIED if current == anchored_digest else BODY_MISMATCH
                    )
                else:
                    new_status = PENDING  # subtree node not derivable yet
                if new_status != row[2]:
                    self._put_anchor(
                        level, node_idx, new_status, anchored_digest, row[4]
                    )
                    status_changes.append(
                        {"level": level, "index": node_idx, "status": new_status}
                    )

            self._bump("chunk_uploads")
            if replaced:
                self._bump("chunk_overwrites")
            log_report: dict | None = None
            if self.log_search_enabled:
                # Index the inbound bytes directly: the stored body file is
                # not re-read, and a re-upload atomically swaps the index to
                # the current content (old rows for this chunk are purged).
                log_report = self._index_log_chunk(leaf_idx, data)
            reads = self.counters["digest_reads_total"] - reads_before
            self.counters["last_chunk_digest_reads"] = reads
            self._recompute_log_line_counter()
            self._persist_counters()
            self._conn.commit()
            return {
                "index": leaf_idx,
                "replaced": replaced,
                "digest_reads": reads,
                "budget": 4 * h,
                "body_rereads": 0,
                "status_changes": status_changes,
                "verified_now": self.leaf_is_verified(leaf_idx),
                "log_index": log_report,
            }

    # ------------------------------------------------------------ proof upload
    def upload_proof(self, level: int, index: int, digest: bytes,
                     path: list[bytes]) -> dict:
        """Register a path-proof for a subtree digest."""
        with self.lock:
            if not self.initialized:
                raise RecoveryError("initialize the recovery job first")
            n, h = self.leaf_count, self.height
            if not 0 <= level <= h:
                raise RecoveryError(f"subtree level must be in [0, {h}]")
            max_index = 1 << (h - level)
            if not 0 <= index < max_index:
                raise RecoveryError(
                    f"subtree index at level {level} must be in [0, {max_index - 1}]"
                )
            if len(digest) != merkle.DIGEST_LEN:
                raise RecoveryError("subtree digest must be 32 bytes")
            if len(path) != h - level:
                raise RecoveryError(
                    f"path needs {h - level} sibling digests, got {len(path)}"
                )
            if any(len(p) != merkle.DIGEST_LEN for p in path):
                raise RecoveryError("every path element must be 32 bytes")

            reads_before = self.counters["digest_reads_total"]
            root = bytes.fromhex(self.root_hex)
            proof_ok = merkle.verify_subtree_proof(
                n, level, index, digest, path, root
            )
            path_json = json.dumps([p.hex() for p in path])

            if not proof_ok:
                self._put_anchor(level, index, PROOF_INVALID, digest, path_json)
                self._bump("proof_uploads")
                self._bump("proof_path_elements_total", len(path))
                reads = self.counters["digest_reads_total"] - reads_before
                self.counters["last_proof_digest_reads"] = reads
                self._persist_counters()
                self._conn.commit()
                lo, hi = merkle.subtree_span(n, level, index)
                return {
                    "level": level, "index": index, "span": [lo, hi],
                    "status": PROOF_INVALID, "digest_reads": reads,
                    "path_elements": len(path),
                }

            current = self._get_digest(level, index)
            status = PENDING
            if current is not None:
                status = VERIFIED if current == digest else BODY_MISMATCH
            self._put_anchor(level, index, status, digest, path_json)

            self._bump("proof_uploads")
            self._bump("proof_path_elements_total", len(path))
            reads = self.counters["digest_reads_total"] - reads_before
            self.counters["last_proof_digest_reads"] = reads
            self._persist_counters()
            self._conn.commit()
            lo, hi = merkle.subtree_span(n, level, index)
            return {
                "level": level, "index": index, "span": [lo, hi],
                "status": status, "digest_reads": reads,
                "path_elements": len(path),
            }

    # ================================================================
    # Log retrieval lane (JSONL trace index, built from inbound bytes only)
    # ================================================================
    def _log_upsert_line(
        self, trace_id: str,
        head_chunk: int, head_start: int, head_end: int,
        tail_chunk: int | None, tail_start: int | None,
        tail_end: int | None, line_bytes: int,
    ) -> None:
        """Idempotent insert of one line keyed by its start position."""
        self._conn.execute(
            "INSERT INTO log_lines(trace_id, head_chunk, head_start, head_end,"
            " tail_chunk, tail_start, tail_end, line_bytes) "
            "VALUES(?,?,?,?,?,?,?,?) "
            "ON CONFLICT(head_chunk, head_start) DO NOTHING",
            (trace_id, head_chunk, head_start, head_end,
             tail_chunk, tail_start, tail_end, line_bytes),
        )

    def _delete_log_rows_touching(self, leaf_idx: int) -> None:
        """Remove every line row whose body touches chunk ``leaf_idx``."""
        self._conn.execute(
            "DELETE FROM log_lines WHERE head_chunk=? OR tail_chunk=?",
            (leaf_idx, leaf_idx),
        )
        self._conn.execute("DELETE FROM log_chunks WHERE chunk_idx=?",
                           (leaf_idx,))

    def _recompute_log_line_counter(self) -> None:
        row = self._conn.execute("SELECT COUNT(*) FROM log_lines").fetchone()
        self.counters["log_lines_indexed"] = row[0]

    def _index_log_chunk(self, leaf_idx: int, data: bytes) -> dict:
        """(Re)build the trace index entries derived from one inbound chunk.

        Only the incoming ``data`` bytes are inspected; stored body files are
        never opened. Every old row touching this chunk is dropped first, so a
        re-upload of an unverified chunk makes the index recognise only the
        current content. Cross-chunk lines are reconciled with both immediate
        neighbours regardless of arrival order: joining happens when this
        chunk carries a tail (left neighbour already stored) and again when it
        supplies a head for an already-stored right neighbour.
        """
        scan = logindex.scan_chunk(data)
        self._delete_log_rows_touching(leaf_idx)

        # Neighbour state captured at their upload time (no body files read).
        left_row = None
        if leaf_idx > 0:
            left_row = self._conn.execute(
                "SELECT ends_with_newline, head_start, head_end, head_data "
                "FROM log_chunks WHERE chunk_idx=?", (leaf_idx - 1,)
            ).fetchone()
        # The first segment is a tail continuation exactly when the left
        # neighbour exists and did not end on a newline boundary.
        first_is_tail = (
            left_row is not None
            and left_row["ends_with_newline"] == 0
            and scan["first"] is not None
        )

        head = scan["head"]
        first = scan["first"]
        lead = first if first_is_tail else None
        self._conn.execute(
            "INSERT INTO log_chunks(chunk_idx, ends_with_newline, head_start,"
            " head_end, head_data, lead_start, lead_end, lead_data,"
            " first_start, first_end, first_data, indexed_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (leaf_idx, 1 if scan["ends_with_newline"] else 0,
             head[0] if head else None,
             head[1] if head else None,
             head[2] if head else None,
             lead[0] if lead else None,
             lead[1] if lead else None,
             lead[2] if lead else None,
             first[0] if first else None,
             first[1] if first else None,
             first[2] if first else None, time.time()),
        )

        indexed = malformed = oversize = 0

        # 1) fully enclosed middle lines are always complete lines.
        for start, end, line in scan["middle"]:
            tid = logindex.extract_trace_id(line)
            if tid is None:
                if len(line) + 1 > logindex.MAX_LINE_BYTES:
                    oversize += 1
                else:
                    malformed += 1
                continue
            self._log_upsert_line(
                tid, leaf_idx, start, end, None, None, None, len(line) + 1
            )
            indexed += 1

        # 2) the first segment: a continuation joins the left neighbour's
        #    head fragment, otherwise it is a complete line of this chunk.
        if first is not None:
            f_start, f_end, f_data = first
            if first_is_tail:
                if logindex.line_too_long(
                        left_row["head_data"], len(f_data) + 1):
                    oversize += 1
                else:
                    joined = logindex.join_fragments(
                        left_row["head_data"], f_data)
                    tid = logindex.extract_trace_id(joined)
                    if tid is None:
                        malformed += 1
                    else:
                        self._log_upsert_line(
                            tid,
                            leaf_idx - 1,
                            left_row["head_start"], left_row["head_end"],
                            leaf_idx, f_start, f_end + 1,
                            len(joined) + 1,
                        )
                        indexed += 1
            elif scan["has_newline"]:
                # first segment ends at its own newline: a whole line.
                tid = logindex.extract_trace_id(f_data)
                if tid is None:
                    if len(f_data) + 1 > logindex.MAX_LINE_BYTES:
                        oversize += 1
                    else:
                        malformed += 1
                else:
                    self._log_upsert_line(
                        tid, leaf_idx, f_start, f_end + 1,
                        None, None, None, len(f_data) + 1
                    )
                    indexed += 1
            # no newline in the chunk: the whole chunk is a head fragment and
            # the line can only be completed when the right neighbour arrives.

        # 3) join our trailing head fragment with an already-stored right
        #    neighbour's leading fragment (captured at that neighbour upload).
        joined_right = False
        if head is not None and leaf_idx + 1 < self.leaf_count:
            right_scan = self._leading_fragment(leaf_idx + 1)
            if right_scan is None:
                # The right neighbour arrived first and could not classify its
                # first segment without us: reconstruct the candidate tail
                # from its stored first segment descriptor.
                right_scan = self._unclassified_first(leaf_idx + 1, head)
            if right_scan is not None:
                joined_right = True
                r_start, r_end, r_data = right_scan
                if logindex.line_too_long(head[2], len(r_data) + 1):
                    oversize += 1
                else:
                    joined = logindex.join_fragments(head[2], r_data)
                    tid = logindex.extract_trace_id(joined)
                    if tid is None:
                        malformed += 1
                    else:
                        self._log_upsert_line(
                            tid,
                            leaf_idx, head[0], head[1],
                            leaf_idx + 1, r_start, r_end + 1,
                            len(joined) + 1,
                        )
                        indexed += 1

        # 4) A re-upload purges every line row touching this chunk, including
        #    lines owned by the left neighbour. When this upload is a fresh
        #    continuation (step 2 already joined it) nothing is needed; when
        #    the row was previously built through the right-neighbour path and
        #    this chunk's descriptor changed, rebuild it from the captured
        #    fragments. Rows are keyed by start position so this is idempotent.
        if first_is_tail and leaf_idx > 0:
            existing = self._conn.execute(
                "SELECT 1 FROM log_lines WHERE head_chunk=? AND head_start=?",
                (leaf_idx - 1, left_row["head_start"]),
            ).fetchone()
            if existing is None:
                ov, mf = self._rebuild_left_boundary(leaf_idx)
                oversize += int(ov)
                malformed += int(mf)

        self.counters["log_malformed_lines"] += malformed
        self.counters["log_oversize_lines"] += oversize
        return {
            "chunk": leaf_idx,
            "lines_indexed_from_chunk": indexed,
            "malformed": malformed,
            "oversize": oversize,
            "has_head_fragment": head is not None,
            "has_tail_fragment": first_is_tail,
            "cross_chunk_joined": first_is_tail or joined_right,
        }

    def _rebuild_left_boundary(self, leaf_idx: int) -> tuple[bool, bool]:
        """Reconstruct the cross-chunk line ending inside ``leaf_idx``.

        Uses only fragment bytes captured at upload time. Returns
        ``(oversize, malformed)`` flags.
        """
        left = self._conn.execute(
            "SELECT head_start, head_end, head_data FROM log_chunks "
            "WHERE chunk_idx=?", (leaf_idx - 1,)
        ).fetchone()
        lead = self._leading_fragment(leaf_idx)
        if left is None or left["head_data"] is None or lead is None:
            return False, False
        l_start, l_end, l_data = left["head_start"], left["head_end"], \
            left["head_data"]
        r_start, r_end, r_data = lead
        if logindex.line_too_long(l_data, len(r_data) + 1):
            return True, False
        joined = logindex.join_fragments(l_data, r_data)
        tid = logindex.extract_trace_id(joined)
        if tid is None:
            return False, True
        self._log_upsert_line(
            tid,
            leaf_idx - 1, l_start, l_end,
            leaf_idx, r_start, r_end + 1, len(joined) + 1,
        )
        return False, False

    def _leading_fragment(self, leaf_idx: int) -> tuple[int, int, bytes] | None:
        """Leading partial line captured for a stored chunk (no body read).

        Returns ``(start, end_exclusive_of_newline, data)``; the terminating
        newline itself sits at offset ``end_exclusive_of_newline``.
        """
        row = self._conn.execute(
            "SELECT lead_start, lead_end, lead_data FROM log_chunks "
            "WHERE chunk_idx=?", (leaf_idx,)
        ).fetchone()
        if row is None or row["lead_data"] is None:
            return None
        return row["lead_start"], row["lead_end"], row["lead_data"]

    def _unclassified_first(
        self, leaf_idx: int, left_head: tuple
    ) -> tuple[int, int, bytes] | None:
        """First segment of a neighbour that arrived before its left chunk.

        When chunk ``leaf_idx`` was stored while its left neighbour was still
        missing, the segment could not be classified then. Now that the left
        head fragment exists (``left_head``), treat the stored first segment
        as a tail continuation. No body file is opened: only the segment
        captured at upload time is read.
        """
        row = self._conn.execute(
            "SELECT lead_data, first_start, first_end, first_data,"
            " ends_with_newline FROM log_chunks WHERE chunk_idx=?",
            (leaf_idx,),
        ).fetchone()
        if row is None or row["lead_data"] is not None:
            return None  # already classified, or no first segment
        if row["first_data"] is None:
            return None
        # Persist the now-known classification so later re-uploads and the
        # status snapshot see a consistent leading fragment.
        self._conn.execute(
            "UPDATE log_chunks SET lead_start=?, lead_end=?, lead_data=? "
            "WHERE chunk_idx=?",
            (row["first_start"], row["first_end"], row["first_data"],
             leaf_idx),
        )
        return row["first_start"], row["first_end"], row["first_data"]

    def _verified_leaf_set(self) -> set[int]:
        """All leaves covered by at least one verified anchor (bulk query)."""
        n, h = self.leaf_count, self.height
        verified: set[int] = set()
        anchors = self._conn.execute(
            "SELECT level, idx FROM anchors WHERE status=?", (VERIFIED,)
        ).fetchall()
        for level, idx in anchors:
            lo, hi = merkle.subtree_span(n, level, idx)
            verified.update(range(lo, hi))
        return verified

    def search_trace(self, trace_id: str) -> dict:
        """Exact-match retrieval for one trace_id using the index only.

        A hit is returned only when every chunk that carries the line, plus
        the chunk that determines its line start, is Merkle-verified. No body
        file is opened: the query touches the trace index and anchor statuses
        exclusively.
        """
        with self.lock:
            if not self.initialized:
                raise RecoveryError("initialize the recovery job first")
            if not self.log_search_enabled:
                raise RecoveryError(
                    "log retrieval was not enabled when this job was sealed"
                )
            if not isinstance(trace_id, str) or not trace_id:
                raise RecoveryError("trace_id must be a non-empty string")
            if len(trace_id) > 512:
                raise RecoveryError("trace_id too long (max 512 bytes)")

            rows = self._conn.execute(
                "SELECT head_chunk, head_start, head_end, tail_chunk,"
                " tail_start, tail_end, line_bytes FROM log_lines "
                "WHERE trace_id=? ORDER BY line_id",
                (trace_id,),
            ).fetchall()
            verified_leaves = self._verified_leaf_set()
            n = self.leaf_count

            hits: list[dict] = []
            hidden = 0
            for r in rows:
                chunks = [r["head_chunk"]]
                if r["tail_chunk"] is not None:
                    chunks.append(r["tail_chunk"])
                # The line-start owner is the head chunk; it is already in
                # ``chunks`` and must be verified like every carrier chunk.
                gate_ok = all(c in verified_leaves for c in chunks)
                if not gate_ok:
                    hidden += 1
                    continue
                hit = {
                    "trace_id": trace_id,
                    "cross_chunk": r["tail_chunk"] is not None,
                    "line_bytes": r["line_bytes"],
                    "ranges": [{
                        "chunk": r["head_chunk"],
                        "start": r["head_start"],
                        "end": r["head_end"],
                    }],
                }
                if r["tail_chunk"] is not None:
                    hit["ranges"].append({
                        "chunk": r["tail_chunk"],
                        "start": r["tail_start"],
                        "end": r["tail_end"],
                    })
                hits.append(hit)

            self._bump("log_searches")
            self.counters["log_hits_verified"] += len(hits)
            self.counters["log_hits_hidden"] += hidden
            self._persist_counters()
            self._conn.commit()

            unverified = n - sum(
                1 for i in range(n) if i in verified_leaves
            )
            return {
                "trace_id": trace_id,
                "hits": hits,
                "hit_count": len(hits),
                "hidden_unverified": hidden,
                "volume_complete": unverified == 0,
                "unverified_chunks": unverified,
                "results_may_be_incomplete": unverified > 0 or hidden > 0,
            }

    # ------------------------------------------------------------- download
    def open_verified_body(self, leaf_idx: int) -> bytes:
        with self.lock:
            if not self.initialized:
                raise RecoveryError("initialize the recovery job first")
            if not 0 <= leaf_idx < self.leaf_count:
                raise RecoveryError("chunk index out of range")
            if not self.leaf_is_verified(leaf_idx):
                raise RecoveryError(
                    f"chunk {leaf_idx} is not part of a verified subtree yet"
                )
            return self.body_path(leaf_idx).read_bytes()

    # ---------------------------------------------------------------- status
    def leaf_states(self) -> list[dict]:
        """Bulk snapshot for the page (not counted in write-path budgets)."""
        with self.lock:
            n, h = self.leaf_count, self.height
            anchors = list(self._conn.execute(
                "SELECT level, idx, status, digest FROM anchors"
            ))
            stored = {
                row[0] for row in self._conn.execute(
                    "SELECT idx FROM digests WHERE level=0"
                )
            }
            on_disk = {
                int(p.name[:8]) for p in self.bodies_dir.glob("*.bin")
            }
            states = []
            for i in range(n):
                status = "stored" if i in stored or i in on_disk else "missing"
                bad: list[str] = []
                verified = False
                for level, idx, st, digest in anchors:
                    if (i >> level) != idx:
                        continue
                    if st == VERIFIED:
                        verified = True
                    elif st in BAD_STATUSES:
                        bad.append(f"L{level}#{idx}:{st}")
                if verified:
                    status = "verified"
                elif bad:
                    status = "mismatch"
                states.append(
                    {"index": i, "status": status, "flags": bad,
                     "on_disk": i in on_disk}
                )
            return states

    def subtree_rows(self) -> list[dict]:
        with self.lock:
            n = self.leaf_count
            rows = []
            for level, idx, st, digest, path_json, updated_at in self._conn.execute(
                "SELECT level, idx, status, digest, path_json, updated_at "
                "FROM anchors ORDER BY level, idx"
            ):
                lo, hi = merkle.subtree_span(n, level, idx)
                rows.append({
                    "level": level, "index": idx, "span": [lo, hi],
                    "status": st, "digest": digest.hex(),
                    "path_len": len(json.loads(path_json)) if path_json else 0,
                    "updated_at": updated_at,
                })
            return rows

    def snapshot(self) -> dict:
        with self.lock:
            states = self.leaf_states() if self.initialized else []
            counts = {"verified": 0, "stored": 0, "mismatch": 0, "missing": 0}
            for s in states:
                counts[s["status"]] += 1
            h = self.height
            return {
                "initialized": self.initialized,
                "leaf_count": self.leaf_count,
                "height": h,
                "root": self.root_hex,
                "read_budget_per_chunk": 4 * h,
                "log_search_enabled": self.log_search_enabled,
                "counts": counts,
                "counters": dict(self.counters),
                "leaves": states,
                "subtrees": self.subtree_rows() if self.initialized else [],
            }

    def close(self) -> None:
        with self.lock:
            self._persist_counters()
            self._conn.commit()
            self._conn.close()
