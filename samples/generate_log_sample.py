#!/usr/bin/env python3
"""Generate a JSONL log volume whose lines deliberately cross chunk edges.

Unlike ``generate_sample.py`` (binary Merkle fixtures), this produces the
operational shape of the problem statement: UTF-8 JSONL, one JSON object per
line, every line newline-terminated and <= 64 KiB, with several lines split
across two adjacent pieces so the trace retrieval lane's cross-chunk join and
verification gate can be exercised end to end.

Output under ``--out`` (created empty):

    log/full.jsonl                the original sealed volume, one line each
    chunks/chunk_00000000.bin ... fixed-width pieces (the last one padded)
    root.txt, tree.json           Merkle root and all node digests
    proofs/proof_L<level>_<idx>.json
    manifest.json                 layout, crossing map and expected hit ranges

Standard library only.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import merkle  # noqa: E402


def build_proof(levels, level, index):
    path, idx = [], index
    for lev in range(level, len(levels) - 1):
        path.append(levels[lev][idx ^ 1].hex())
        idx //= 2
    return path


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--leaves", type=int, default=8)
    ap.add_argument("--chunk-size", type=int, default=120,
                    help="fixed piece width; small by design so lines cross")
    ap.add_argument("--subtree-level", type=int, default=1)
    ap.add_argument("--out", default="sample_log")
    args = ap.parse_args()

    if not merkle.is_power_of_two(args.leaves):
        raise SystemExit("leaves must be a power of two")
    h = merkle.tree_height(args.leaves)

    out = Path(args.out)
    if out.exists():
        shutil.rmtree(out)
    (out / "log").mkdir(parents=True)
    (out / "chunks").mkdir()
    (out / "proofs").mkdir()

    # Build lines with deterministic, varied widths; multibyte UTF-8 is used
    # in several messages so byte offsets (not character offsets) are tested.
    lines: list[bytes] = []
    for i in range(40):
        msg = f"值班消息 {i} " + ("数据" * (i % 5))
        obj = {"trace_id": f"trc-{i:04d}", "seq": i, "msg": msg}
        lines.append((json.dumps(obj, ensure_ascii=False) + "\n").encode())
    # explicit long cross-boundary line, still under 64 KiB
    lines[10] = (json.dumps({
        "trace_id": "trc-cross-long",
        "seq": 10,
        "pad": "边" * 40,
    }, ensure_ascii=False) + "\n").encode()

    blob = b"".join(lines)
    (out / "log" / "full.jsonl").write_bytes(blob)

    width = args.chunk_size
    raw_pieces = [blob[i:i + width]
                  for i in range(0, len(blob), width)]
    if len(raw_pieces) > args.leaves:
        raise SystemExit(
            f"need at least {len(raw_pieces)} leaves for this volume, got "
            f"{args.leaves}; raise --leaves or --chunk-size")
    # pad up to the requested power-of-two leaf count with standalone lines
    pieces = list(raw_pieces)
    while len(pieces) < args.leaves:
        pieces.append((json.dumps({
            "trace_id": f"trc-pad-{len(pieces):04d}",
            "msg": "padding line",
        }, ensure_ascii=False) + "\n").encode())

    leaves = [merkle.leaf_digest(p) for p in pieces]
    levels = merkle.build_levels(leaves)
    root = levels[-1][0]
    (out / "root.txt").write_text(root.hex() + "\n")
    (out / "tree.json").write_text(
        json.dumps([[d.hex() for d in lev] for lev in levels], indent=2))
    for i, p in enumerate(pieces):
        (out / "chunks" / f"chunk_{i:08d}.bin").write_bytes(p)

    # proofs at the requested subtree level
    n_sub = 1 << (h - args.subtree_level)
    span = 1 << args.subtree_level
    proof_files = []
    for j in range(n_sub):
        lo = j * span
        payload = {
            "level": args.subtree_level, "index": j,
            "span": [lo, lo + span],
            "digest": levels[args.subtree_level][j].hex(),
            "path": build_proof(levels, args.subtree_level, j),
        }
        name = f"proof_L{args.subtree_level}_{j:04d}.json"
        (out / "proofs" / name).write_text(json.dumps(payload, indent=2))
        proof_files.append(f"proofs/{name}")

    # expected crossing map: line -> global span -> per-chunk byte ranges
    crossings = []
    pos = 0
    for raw in lines:
        start, end = pos, pos + len(raw)
        owners = sorted({b // width for b in range(start, end)})
        entry = {
            "trace_id": json.loads(raw[:-1])["trace_id"],
            "global_start": start, "global_end": end,
            "chunks": owners,
            "cross_chunk": len(owners) == 2,
        }
        ranges = []
        for c in owners:
            s = max(start, c * width) - c * width
            e = min(end, (c + 1) * width) - c * width
            ranges.append({"chunk": c, "start": s, "end": e})
        entry["ranges"] = ranges
        if entry["cross_chunk"]:
            crossings.append(entry)
        pos = end

    manifest = {
        "leaf_count": args.leaves,
        "height": h,
        "chunk_size": width,
        "root": root.hex(),
        "subtree_level": args.subtree_level,
        "proof_files": proof_files,
        "crossing_count": len(crossings),
        "crossings": crossings,
        "trace_ids": [json.loads(x[:-1])["trace_id"] for x in lines],
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    print(json.dumps({k: manifest[k] for k in
                      ("leaf_count", "height", "chunk_size",
                       "crossing_count", "root")}, indent=2))
    print(f"\nJSONL sample written to {out}/ "
          f"({len(crossings)} deliberately cross-chunk lines)")


if __name__ == "__main__":
    main()
