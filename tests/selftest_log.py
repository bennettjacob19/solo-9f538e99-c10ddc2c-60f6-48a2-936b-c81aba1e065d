"""Tests for the optional JSONL trace retrieval lane.

Covers, in order:

* pure JSONL scanning / fragment joining primitives;
* single- and cross-chunk indexing, including out-of-order arrival;
* the verification gate (line-start carrier and every carrier chunk must be
  Merkle-verified before a hit is returned);
* unverified re-upload replacing index content, verified re-upload blocked;
* the 64 KiB line limit, malformed lines, empty-piece rejection;
* "results may be incomplete" while the volume is not fully verified;
* restart persistence of the index and counters;
* the no-body-reread invariant on every write/query path;
* concurrent searches still answering while proofs keep arriving;
* the Flask routes end to end.

Run with the project root on PYTHONPATH::

    python -m tests.selftest_log
"""

from __future__ import annotations

import io
import json
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import logindex, merkle  # noqa: E402
from app.store import (  # noqa: E402
    PENDING, VERIFIED, RecoveryError, RecoveryStore, VerifiedError,
)
from app.web import create_app  # noqa: E402

PASS = 0
FAIL = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ok   {name}")
    else:
        FAIL += 1
        print(f"  FAIL {name} {detail}")


def proof_for(levels, level, index):
    path, idx = [], index
    for lev in range(level, len(levels) - 1):
        path.append(levels[lev][idx ^ 1])
        idx //= 2
    return path


def line(tid: str, **extra) -> bytes:
    return (json.dumps({"trace_id": tid, **extra}, ensure_ascii=False)
            + "\n").encode("utf-8")


def fresh_store(n: int = 8) -> tuple[RecoveryStore, list[bytes], list[list[bytes]], str]:
    tmp = tempfile.mkdtemp(prefix="recovery-log-")
    st = RecoveryStore(tmp)
    chunks = [f"log-chunk-{i:04d}".encode().ljust(64, b".") for i in range(n)]
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)
    st.initialize(n, levels[-1][0].hex(), log_search=True)
    return st, chunks, levels, tmp


# ------------------------------------------------------------- pure primitives
def test_primitives() -> None:
    print("[logindex primitives]")
    s = logindex.scan_chunk(b'{"trace_id":"a"}\n{"trace_id":"b"}\n')
    check("two enclosed lines", len(s["middle"]) == 1 and s["first"] is not None
          and s["head"] is None and s["ends_with_newline"])
    check("first segment carries line a",
          s["first"] == (0, 16, b'{"trace_id":"a"}'))
    check("extract trace id",
          logindex.extract_trace_id(b'{"trace_id":"a"}') == "a")
    check("missing trace id -> None",
          logindex.extract_trace_id(b'{"other":1}') is None)
    check("non-string trace id -> None",
          logindex.extract_trace_id(b'{"trace_id":7}') is None)
    check("bad json -> None",
          logindex.extract_trace_id(b"{not json") is None)
    check("bad utf8 -> None",
          logindex.extract_trace_id(b"\xff\xfe") is None)

    empty_raised = False
    try:
        logindex.scan_chunk(b"")
    except logindex.LogLineError:
        empty_raised = True
    check("empty chunk rejected at scan", empty_raised)

    # cross-chunk fragments: the primitive only reports raw segments; the
    # store decides continuation vs. complete line from neighbour state.
    left = logindex.scan_chunk(b'{"trace_id":"d",')
    right = logindex.scan_chunk(b'"v":1}\n')
    check("no-newline chunk is one head segment",
          left["has_newline"] is False
          and left["head"] == (0, 16, b'{"trace_id":"d",')
          and left["middle"] == [])
    check("right first segment is its candidate tail",
          right["first"] == (0, 6, b'"v":1}')
          and right["head"] is None and right["ends_with_newline"])
    joined = logindex.join_fragments(left["head"][2], right["first"][2])
    check("fragment join parses",
          logindex.extract_trace_id(joined) == "d")

    # oversize accounting
    check("64 KiB line boundary",
          not logindex.line_too_long(b"x" * 100, logindex.MAX_LINE_BYTES - 100)
          and logindex.line_too_long(b"x" * 100, logindex.MAX_LINE_BYTES - 99))


# ------------------------------------------------------------- indexing rules
def test_single_and_cross_chunk_indexing() -> None:
    print("[single + cross chunk indexing]")
    tmp = tempfile.mkdtemp(prefix="recovery-log2-")
    # Build a real JSONL volume, then cut it into fixed-width pieces.
    records = [line(f"trace-{i:03d}", k=i) for i in range(12)]
    blob = b"".join(records)
    width = 97  # deliberately misaligned with line boundaries
    pieces = [blob[i:i + width] for i in range(0, len(blob), width)]
    n = 1 << (len(pieces) - 1).bit_length()
    while len(pieces) < n:
        pieces.append(line("padding", p=len(pieces)))

    leaves = [merkle.leaf_digest(p) for p in pieces]
    levels = merkle.build_levels(leaves)
    st = RecoveryStore(tmp)
    st.initialize(n, levels[-1][0].hex(), log_search=True)

    # upload right half first to exercise out-of-order neighbour joins
    for i in range(n // 2, n):
        st.upload_chunk(i, pieces[i])
    for i in range(n // 2 - 1, -1, -1):
        st.upload_chunk(i, pieces[i])

    # every record must be indexed exactly once (hidden behind unverified
    # chunks until proofs arrive, but present in the index)
    for i, rec in enumerate(records):
        tid = f"trace-{i:03d}"
        res = st.search_trace(tid)
        check(f"record {i} indexed", res["hidden_unverified"] == 1,
              json.dumps(res))
    check("no phantom hits",
          st.search_trace("trace-999")["hit_count"] == 0
          and st.search_trace("trace-999")["hidden_unverified"] == 0)

    # verify the whole volume: every hidden candidate becomes a hit
    st.upload_proof(st.height, 0, levels[-1][0], [])
    for i, rec in enumerate(records):
        tid = f"trace-{i:03d}"
        res = st.search_trace(tid)
        check(f"record {i} hits after verification", res["hit_count"] == 1,
              json.dumps(res))

    # locate the deliberately cross-chunk record and inspect its ranges
    cross = None
    for i, rec in enumerate(records):
        start = sum(len(r) for r in records[:i])
        end = start + len(rec)
        if start // width != (end - 1) // width:
            cross = (i, start, end)
            break
    assert cross is not None
    i, start, end = cross
    res = st.search_trace(f"trace-{i:03d}")
    hit = res["hits"][0]
    check("cross-chunk hit flagged", hit["cross_chunk"])
    check("cross-chunk hit has two ranges", len(hit["ranges"]) == 2)
    r0, r1 = hit["ranges"]
    check("ranges are adjacent chunks",
          r0["chunk"] + 1 == r1["chunk"])
    # reconstruct the exact line from the reported ranges
    rebuilt = pieces[r0["chunk"]][r0["start"]:r0["end"]]
    rebuilt += pieces[r1["chunk"]][r1["start"]:r1["end"]]
    check("reported ranges reconstruct the full line incl newline",
          rebuilt == records[i])
    check("line_bytes matches", hit["line_bytes"] == len(records[i]))

    # single-chunk hit shape
    single = next(i for i, rec in enumerate(records)
                  if (sum(len(r) for r in records[:i]) // width)
                  == ((sum(len(r) for r in records[:i + 1]) - 1) // width))
    hit = st.search_trace(f"trace-{single:03d}")["hits"][0]
    check("single-chunk hit shape",
          not hit["cross_chunk"] and len(hit["ranges"]) == 1)
    st.close()


def test_verification_gate() -> None:
    print("[verification gate: cross-chunk line before/after proofs]")
    tmp = tempfile.mkdtemp(prefix="recovery-log3-")
    # hand-craft a line crossing the boundary of chunks 1 and 2
    pieces = [
        line("t0"),
        b'{"trace_id":"cross", "msg": "head-',
        b'tail-part"}\n' + line("t2"),
        line("t3"),
    ]
    n = 4
    leaves = [merkle.leaf_digest(p) for p in pieces]
    levels = merkle.build_levels(leaves)
    st = RecoveryStore(tmp)
    st.initialize(n, levels[-1][0].hex(), log_search=True)
    for i, p in enumerate(pieces):
        st.upload_chunk(i, p)

    res = st.search_trace("cross")
    check("indexed but hidden before verification",
          res["hit_count"] == 0 and res["hidden_unverified"] == 1)
    check("incomplete warning while unverified",
          res["results_may_be_incomplete"] and not res["volume_complete"])

    # verify only chunks 0..1 (subtree L1#0): cross line still hidden because
    # its tail carrier (chunk 2) is unverified
    st.upload_proof(1, 0, levels[1][0], proof_for(levels, 1, 0))
    res = st.search_trace("cross")
    check("head verified, tail not -> still hidden",
          res["hit_count"] == 0 and res["hidden_unverified"] == 1)

    # a fully verified single-chunk line inside the verified subtree hits
    hit = st.search_trace("t0")
    check("verified single-chunk line hits", hit["hit_count"] == 1)
    check("hit reports chunk + byte range",
          hit["hits"][0]["ranges"] == [{"chunk": 0, "start": 0,
                                        "end": len(pieces[0])}])
    check("whole volume still reported incomplete",
          hit["results_may_be_incomplete"] and not hit["volume_complete"])

    # verify the right subtree -> cross line now hits
    st.upload_proof(1, 1, levels[1][1], proof_for(levels, 1, 1))
    res = st.search_trace("cross")
    check("cross line hits once both carriers verified",
          res["hit_count"] == 1 and res["hidden_unverified"] == 0)
    r0, r1 = res["hits"][0]["ranges"]
    check("line-start chunk is head carrier",
          r0["chunk"] == 1 and r1["chunk"] == 2)
    rebuilt = pieces[1][r0["start"]:r0["end"]] + pieces[2][r1["start"]:r1["end"]]
    check("cross ranges reconstruct exact line",
          rebuilt == b'{"trace_id":"cross", "msg": "head-tail-part"}\n')
    check("volume complete after all verified",
          res["volume_complete"] and not res["results_may_be_incomplete"])
    st.close()


def test_reupload_replaces_index() -> None:
    print("[re-upload: only current content is recognised]")
    st, _, _, _ = fresh_store(4)
    old = line("old-trace") + b'{"trace_id":"keep"}\n'
    st.upload_chunk(1, old)
    check("old trace indexed",
          st.search_trace("old-trace")["hidden_unverified"] == 1)

    new = line("new-trace") + b'{"trace_id":"keep"}\n'
    rep = st.upload_chunk(1, new)
    check("re-upload accepted while unverified", rep["replaced"])
    check("old trace gone after re-upload",
          st.search_trace("old-trace")["hit_count"] == 0
          and st.search_trace("old-trace")["hidden_unverified"] == 0)
    check("new trace indexed",
          st.search_trace("new-trace")["hidden_unverified"] == 1)
    check("kept trace still present once",
          st.search_trace("keep")["hidden_unverified"] == 1)

    # cross-chunk re-upload: old joined row must be purged, new one built
    left_old = b'{"trace_id":"x-old",'
    right = b'"z":1}\n'
    st.upload_chunk(2, left_old)
    st.upload_chunk(3, right)
    check("old cross line indexed",
          st.search_trace("x-old")["hidden_unverified"] == 1)
    left_new = b'{"trace_id":"x-new",'
    st.upload_chunk(2, left_new)
    check("old cross line purged",
          st.search_trace("x-old")["hidden_unverified"] == 0)
    check("new cross line indexed",
          st.search_trace("x-new")["hidden_unverified"] == 1)

    # verified chunk re-upload stays blocked (baseline rule), index untouched
    n = 4
    good = line("locked")
    chunks = [good, good, good, good]
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)
    tmp = tempfile.mkdtemp(prefix="recovery-log4-")
    st2 = RecoveryStore(tmp)
    st2.initialize(n, levels[-1][0].hex(), log_search=True)
    for i, c in enumerate(chunks):
        st2.upload_chunk(i, c)
    st2.upload_proof(2, 0, levels[2][0], proof_for(levels, 2, 0))
    blocked = False
    try:
        st2.upload_chunk(0, line("intruder"))
    except VerifiedError:
        blocked = True
    check("verified re-upload blocked", blocked)
    # all four verified chunks carry the same line: four legitimate hits,
    # none of them replaced by the rejected intruder upload
    check("verified index content unchanged",
          st2.search_trace("locked")["hit_count"] == 4)
    check("intruder never indexed",
          st2.search_trace("intruder")["hit_count"] == 0)
    st.close()
    st2.close()


def test_limits_and_malformed() -> None:
    print("[64 KiB limit, malformed lines, empty pieces]")
    st, _, _, _ = fresh_store(4)
    empty_blocked = False
    try:
        st.upload_chunk(0, b"")
    except RecoveryError:
        empty_blocked = True
    check("empty piece rejected when log search enabled", empty_blocked)

    ok_line = line("ok")
    huge = b'{"trace_id":"big", "pad":"' + b"a" * (64 * 1024) + b'"}\n'
    check("huge line exceeds 64 KiB", len(huge) > logindex.MAX_LINE_BYTES)
    st.upload_chunk(0, ok_line + huge)
    check("valid neighbour of huge line still indexed",
          st.search_trace("ok")["hidden_unverified"] == 1)
    check("oversize counter bumped",
          st.counters["log_oversize_lines"] >= 1)

    st.upload_chunk(1, b"not json at all\n" + line("good2")
                    + b'{"trace_id": 123}\n')
    check("malformed lines skipped, good one indexed",
          st.search_trace("good2")["hidden_unverified"] == 1
          and st.counters["log_malformed_lines"] >= 2)

    # cross-chunk oversize: head in 2, tail in 3
    big_head = b'{"trace_id":"bigcross", "p":"' + b"b" * (64 * 1024)
    big_tail = b'"}\n'
    st.upload_chunk(2, big_head)
    st.upload_chunk(3, big_tail)
    check("oversize cross line not indexed",
          st.search_trace("bigcross")["hit_count"] == 0
          and st.search_trace("bigcross")["hidden_unverified"] == 0)
    st.close()


def test_restart_persistence() -> None:
    print("[index + counters survive restart]")
    tmp = tempfile.mkdtemp(prefix="recovery-log5-")
    pieces = [line("a"), b'{"trace_id":"cross",', b'"x":1}\n' + line("c"),
              line("d")]
    n = 4
    leaves = [merkle.leaf_digest(p) for p in pieces]
    levels = merkle.build_levels(leaves)
    st = RecoveryStore(tmp)
    st.initialize(n, levels[-1][0].hex(), log_search=True)
    for i, p in enumerate(pieces):
        st.upload_chunk(i, p)
    st.search_trace("cross")
    st.search_trace("a")
    searches_before = st.counters["log_searches"]
    rows_before = st.counters["log_lines_indexed"]
    st.close()

    st2 = RecoveryStore(tmp)
    check("log_search flag survives restart", st2.log_search_enabled)
    check("index rows survive restart",
          st2.counters["log_lines_indexed"] == rows_before)
    res = st2.search_trace("cross")
    check("cross line still indexed after restart",
          res["hidden_unverified"] == 1)
    check("search counters survive restart",
          st2.counters["log_searches"] == searches_before + 1)

    # resume: upload a proof after restart, gate opens without re-indexing
    st2.upload_proof(1, 0, levels[1][0], proof_for(levels, 1, 0))
    st2.upload_proof(1, 1, levels[1][1], proof_for(levels, 1, 1))
    res = st2.search_trace("cross")
    check("post-restart proof completes verification",
          res["hit_count"] == 1 and res["volume_complete"])
    st2.close()


def test_no_body_reread() -> None:
    print("[write + query paths never open stored body files]")
    tmp = tempfile.mkdtemp(prefix="recovery-log6-")
    pieces = [line(f"t{i}") + b'{"trace_id":' + f'"c{i}"'.encode() + b'}\n'
              for i in range(8)]
    # force a cross-chunk line between 3 and 4
    pieces[3] = pieces[3] + b'{"trace_id":"join",'
    pieces[4] = b'"v":9}\n' + pieces[4]
    n = 8
    leaves = [merkle.leaf_digest(p) for p in pieces]
    levels = merkle.build_levels(leaves)
    st = RecoveryStore(tmp)
    st.initialize(n, levels[-1][0].hex(), log_search=True)

    real_open = io.open
    bodies = st.bodies_dir

    def guarded_open(file, mode="r", *a, **kw):
        if str(file).startswith(str(bodies)) and any(
                ch in mode for ch in ("r", "+")):
            raise AssertionError(f"stored body re-opened: {file} mode={mode}")
        return real_open(file, mode, *a, **kw)

    import builtins
    builtins.open = guarded_open
    try:
        # out-of-order uploads + one re-upload, all indexing from inbound bytes
        for i in (7, 6, 5, 4, 3, 2, 1, 0):
            st.upload_chunk(i, pieces[i])
        st.upload_chunk(4, pieces[4])
        # proofs and queries
        for j in range(2):
            st.upload_proof(2, j, levels[2][j], proof_for(levels, 2, j))
        for tid in ("join", "t0", "t7", "missing"):
            st.search_trace(tid)
    finally:
        builtins.open = real_open
    check("body re-read counter stays zero",
          st.counters["body_rereads_total"] == 0)
    check("cross line found through index only",
          st.search_trace("join")["hit_count"] == 1)
    st.close()


def test_concurrent_search_during_proofs() -> None:
    print("[searches on verified chunks continue while proofs arrive]")
    tmp = tempfile.mkdtemp(prefix="recovery-log7-")
    pieces = [line(f"t{i}") for i in range(8)]
    n = 8
    leaves = [merkle.leaf_digest(p) for p in pieces]
    levels = merkle.build_levels(leaves)
    st = RecoveryStore(tmp)
    st.initialize(n, levels[-1][0].hex(), log_search=True)
    for i, p in enumerate(pieces):
        st.upload_chunk(i, p)
    # verify left subtree (chunks 0..3) up front
    st.upload_proof(2, 0, levels[2][0], proof_for(levels, 2, 0))

    errors: list[str] = []
    saw_hits = {"n": 0}
    stop = threading.Event()

    def reader():
        while not stop.is_set():
            try:
                res = st.search_trace("t1")  # lives in verified chunk 1
                if res["hit_count"] == 1:
                    saw_hits["n"] += 1
                else:
                    errors.append(f"unexpected result {res}")
            except Exception as exc:  # noqa: BLE001
                errors.append(str(exc))
            time.sleep(0.001)

    t = threading.Thread(target=reader)
    t.start()
    # hammer proof uploads on the right subtree
    for _ in range(20):
        st.upload_proof(2, 1, levels[2][1], proof_for(levels, 2, 1))
    time.sleep(0.05)
    stop.set()
    t.join()
    check("reader kept returning verified hits",
          saw_hits["n"] > 0 and not errors, str(errors[:3]))
    st.close()


def test_flask_log_routes() -> None:
    print("[flask log-search routes end to end]")
    tmp = tempfile.mkdtemp(prefix="recovery-logweb-")
    pieces = [line("w0"), b'{"trace_id":"cross",', b'"y":2}\n' + line("w2"),
             line("w3")]
    n = 4
    leaves = [merkle.leaf_digest(p) for p in pieces]
    levels = merkle.build_levels(leaves)
    app = create_app(tmp)
    client = app.test_client()

    r = client.post("/init", json={"leaf_count": n,
                                   "root": levels[-1][0].hex(),
                                   "log_search": True})
    check("init with log_search", r.status_code == 200
          and r.get_json()["snapshot"]["log_search_enabled"])

    # empty piece rejected at HTTP layer
    r = client.post("/chunks", json={"index": 0, "body": ""},
                    headers={"Accept": "application/json"})
    check("empty piece HTTP 400", r.status_code == 400)

    for i, p in enumerate(pieces):
        r = client.post(
            "/chunks",
            data={"index": str(i), "body": (io.BytesIO(p), f"c{i}.bin")},
            content_type="multipart/form-data",
            headers={"X-Requested-With": "fetch"},
        )
        check(f"chunk {i} indexed", r.status_code == 200
              and r.get_json()["report"]["log_index"] is not None)

    # search before verification: hidden + incomplete flag
    r = client.get("/search?trace_id=cross",
                   headers={"Accept": "application/json"})
    res = r.get_json()["result"]
    check("search json shape", r.status_code == 200
          and res["hit_count"] == 0 and res["hidden_unverified"] == 1
          and res["results_may_be_incomplete"])

    # missing trace_id parameter
    r = client.get("/search", headers={"Accept": "application/json"})
    check("search without param refused", r.status_code == 400)

    # verify everything then search again
    for j in range(2):
        client.post("/proofs", json={
            "level": 1, "index": j, "digest": levels[1][j].hex(),
            "path": [p.hex() for p in proof_for(levels, 1, j)],
        }, headers={"Accept": "application/json"})
    r = client.get("/search?trace_id=cross",
                   headers={"Accept": "application/json"})
    res = r.get_json()["result"]
    check("cross hit over HTTP with two chunk ranges",
          res["hit_count"] == 1 and len(res["hits"][0]["ranges"]) == 2
          and res["volume_complete"])

    # HTML page renders the search panel and the hit
    r = client.get("/?trace_id=cross")
    check("page renders search panel + hit",
          r.status_code == 200
          and "trace_id 精确查找".encode() in r.data
          and "片 1 内字节".encode() in r.data
          and "片 2 内字节".encode() in r.data)

    # job sealed without log search: lane closed
    app.extensions["recovery_store"].close()
    tmp2 = tempfile.mkdtemp(prefix="recovery-logweb2-")
    app2 = create_app(tmp2)
    c2 = app2.test_client()
    plain = [b"x" * 32 for _ in range(4)]
    lv = merkle.build_levels([merkle.leaf_digest(p) for p in plain])
    c2.post("/init", json={"leaf_count": 4, "root": lv[-1][0].hex()})
    r = c2.get("/search?trace_id=z", headers={"Accept": "application/json"})
    check("search disabled when not enabled at seal", r.status_code == 400)
    snap = c2.get("/snapshot").get_json()
    check("snapshot reports lane disabled",
          snap["log_search_enabled"] is False)
    app2.extensions["recovery_store"].close()


def test_utf8_split_across_boundary() -> None:
    print("[multibyte UTF-8 split across a chunk boundary]")
    obj = {"trace_id": "utf8-split", "msg": "边界测试" * 10}
    raw = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
    # cut inside a multibyte sequence: lead byte on the left, continuation
    # bytes on the right
    cut = next(p - 1 for p in range(1, len(raw) - 1)
               if raw[p] & 0xC0 == 0x80 and raw[p - 1] & 0xC0 != 0x80)
    pieces = [raw[:cut], raw[cut:], line("p2"), line("p3")]
    n = 4
    leaves = [merkle.leaf_digest(p) for p in pieces]
    levels = merkle.build_levels(leaves)
    tmp = tempfile.mkdtemp(prefix="recovery-utf8-")
    st = RecoveryStore(tmp)
    st.initialize(n, levels[-1][0].hex(), log_search=True)
    st.upload_chunk(1, pieces[1])  # right neighbour first
    st.upload_chunk(0, pieces[0])  # late left classification
    st.upload_chunk(2, pieces[2])
    st.upload_chunk(3, pieces[3])
    st.upload_proof(2, 0, levels[2][0], [])
    res = st.search_trace("utf8-split")
    check("split multibyte line hits once", res["hit_count"] == 1)
    hit = res["hits"][0]
    rebuilt = (pieces[0][hit["ranges"][0]["start"]:hit["ranges"][0]["end"]]
               + pieces[1][hit["ranges"][1]["start"]:hit["ranges"][1]["end"]])
    check("byte ranges reconstruct the exact bytes", rebuilt == raw)
    check("rejoined bytes decode as the original JSON string",
          json.loads(rebuilt[:-1].decode("utf-8"))["msg"] == obj["msg"])
    st.close()


def main() -> int:
    t0 = time.time()
    test_primitives()
    test_single_and_cross_chunk_indexing()
    test_verification_gate()
    test_reupload_replaces_index()
    test_limits_and_malformed()
    test_utf8_split_across_boundary()
    test_restart_persistence()
    test_no_body_reread()
    test_concurrent_search_during_proofs()
    test_flask_log_routes()
    print(f"\n{PASS} passed, {FAIL} failed, {time.time() - t0:.1f}s")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
