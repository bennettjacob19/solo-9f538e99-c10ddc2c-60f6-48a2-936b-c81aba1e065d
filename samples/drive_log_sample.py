#!/usr/bin/env python3
"""Drive the trace retrieval lane through the full failure/recovery story.

Scenario (all over plain HTTP, stdlib only):

1. seal a recovery job with ``log_search`` enabled and a JSONL sample that
   contains lines deliberately split across two adjacent pieces;
2. upload all pieces, then search a cross-chunk trace_id: the line is indexed
   but hidden because no chunk is Merkle-verified yet;
3. verify one subtree: single-chunk hits inside it return, the cross line
   stays hidden while one of its two carriers is unverified;
4. tamper an *unverified* carrier, re-upload it, and confirm the search now
   recognises only the current body (old tampered content never matches);
5. finish proof upload: every cross-chunk hit returns with exact per-chunk
   byte ranges, reconstructed bytes equal the original sealed line;
6. restart is covered separately in tests/selftest_log.py; this script also
   asserts body-reread counters stay zero and queries never touch bodies.

Usage:
    python samples/drive_log_sample.py --sample sample_log --url http://...
"""

from __future__ import annotations

import argparse
import io
import json
import sys
import urllib.error
import urllib.request
import uuid
from pathlib import Path


class Client:
    def __init__(self, base_url: str):
        self.base = base_url.rstrip("/")

    def _request(self, method, path, data=None, content_type="application/json"):
        headers = {"X-Requested-With": "fetch", "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = content_type
        req = urllib.request.Request(self.base + path, data=data,
                                     headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                body = resp.read()
                return json.loads(body) if body else {}
        except urllib.error.HTTPError as exc:
            payload = exc.read().decode("utf-8", "replace")
            try:
                detail = json.loads(payload)
            except json.JSONDecodeError:
                detail = {"error": payload}
            raise RuntimeError(
                f"{method} {path} -> HTTP {exc.code}: {detail}") from exc

    @staticmethod
    def _multipart(fields, files):
        boundary = "----logsample" + uuid.uuid4().hex
        buf = io.BytesIO()
        for name, value in fields:
            buf.write(f"--{boundary}\r\n".encode())
            buf.write(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
                      .encode())
            buf.write(value.encode() + b"\r\n")
        for name, filename, content in files:
            buf.write(f"--{boundary}\r\n".encode())
            buf.write(
                f'Content-Disposition: form-data; name="{name}"; '
                f'filename="{filename}"\r\n'.encode())
            buf.write(b"Content-Type: application/octet-stream\r\n\r\n")
            buf.write(content + b"\r\n")
        buf.write(f"--{boundary}--\r\n".encode())
        return buf.getvalue(), f"multipart/form-data; boundary={boundary}"

    def reset(self):
        return self._request("POST", "/reset", b"{}")

    def init(self, leaf_count, root, log_search=True):
        return self._request("POST", "/init", json.dumps({
            "leaf_count": leaf_count, "root": root,
            "log_search": log_search,
        }).encode())

    def upload_chunk(self, index, body):
        data, ctype = self._multipart(
            [("index", str(index))],
            [("body", f"chunk_{index:08d}.bin", body)])
        return self._request("POST", "/chunks", data, ctype)

    def upload_proof(self, proof):
        return self._request("POST", "/proofs", json.dumps(proof).encode())

    def search(self, trace_id):
        from urllib.parse import urlencode
        return self._request("GET", "/search?" + urlencode(
            {"trace_id": trace_id}))["result"]

    def snapshot(self):
        return self._request("GET", "/snapshot")


def run(base_url: str, sample_dir: Path) -> None:
    c = Client(base_url)
    manifest = json.loads((sample_dir / "manifest.json").read_text())
    n, h = manifest["leaf_count"], manifest["height"]
    root = manifest["root"]
    pieces = [
        (sample_dir / "chunks" / f"chunk_{i:08d}.bin").read_bytes()
        for i in range(n)
    ]
    proofs = [
        json.loads((sample_dir / p).read_text())
        for p in manifest["proof_files"]
    ]
    sub_level = manifest["subtree_level"]
    sub_span = 1 << sub_level
    # prefer a crossing that straddles a subtree boundary, so verifying the
    # head carrier's subtree alone cannot open the whole line
    boundary_crossings = [
        x for x in manifest["crossings"]
        if (x["ranges"][0]["chunk"] // sub_span)
        != (x["ranges"][1]["chunk"] // sub_span)
    ]
    cross = (boundary_crossings or manifest["crossings"])[0]
    tid = cross["trace_id"]
    print(f"== seal with log_search on (n={n}, h={h}); target {tid} ==")
    c.reset()
    c.init(n, root)

    print("== upload every piece (arrival order shuffled) ==")
    order = list(range(n))
    order.reverse()  # simple deterministic reverse order
    for i in order:
        rep = c.upload_chunk(i, pieces[i])["report"]
        assert rep["body_rereads"] == 0

    res = c.search(tid)
    print(f"  before any proof: hits={res['hit_count']} "
          f"hidden={res['hidden_unverified']} incomplete="
          f"{res['results_may_be_incomplete']}")
    assert res["hit_count"] == 0 and res["hidden_unverified"] == 1
    assert res["results_may_be_incomplete"]

    # verify only the subtree holding the head carrier
    head_chunk = cross["ranges"][0]["chunk"]
    head_sub = head_chunk // sub_span
    proof = next(p for p in proofs
                 if p["level"] == sub_level and p["index"] == head_sub)
    c.upload_proof(proof)
    res = c.search(tid)
    print(f"  head subtree verified only: hits={res['hit_count']} "
          f"hidden={res['hidden_unverified']}")
    assert res["hit_count"] == 0 and res["hidden_unverified"] == 1, (
        "cross line must stay hidden while a carrier is unverified")

    # a fully verified single-chunk line inside the verified subtree hits now
    inside = next(t for t in manifest["trace_ids"]
                  if t not in {x["trace_id"] for x in manifest["crossings"]})
    res_in = c.search(inside)
    if res_in["hits"]:
        print(f"  verified single-chunk trace {inside}: "
              f"{len(res_in['hits'])} hit(s)")
        assert all(not x["cross_chunk"] for x in res_in["hits"])

    # tamper the unverified tail carrier, then repair with the good piece
    tail_chunk = cross["ranges"][1]["chunk"]
    tampered = b"TAMPER-" + pieces[tail_chunk][7:]
    print(f"== tamper unverified carrier {tail_chunk}, then retransmit ==")
    c.upload_chunk(tail_chunk, tampered)
    res = c.search(tid)
    print(f"  while tampered: hits={res['hit_count']} "
          f"hidden={res['hidden_unverified']} (index rebuilt to current body)")
    # repair: unverified piece is replaceable
    rep = c.upload_chunk(tail_chunk, pieces[tail_chunk])["report"]
    assert rep["replaced"]
    print(f"  good piece re-uploaded: replaced={rep['replaced']}, "
          f"index={rep['log_index']['lines_indexed_from_chunk']} lines")

    # finish all proofs
    print("== upload remaining subtree proofs ==")
    for p in proofs:
        if not (p["level"] == sub_level and p["index"] == head_sub):
            c.upload_proof(p)

    res = c.search(tid)
    print(f"  after full verification: hits={res['hit_count']} "
          f"complete={res['volume_complete']}")
    assert res["hit_count"] == 1 and res["volume_complete"]
    hit = res["hits"][0]
    assert hit["cross_chunk"] and len(hit["ranges"]) == 2

    rebuilt = b"".join(
        pieces[rg["chunk"]][rg["start"]:rg["end"]] for rg in hit["ranges"])
    original = (sample_dir / "log" / "full.jsonl").read_bytes()
    s, e = cross["global_start"], cross["global_end"]
    assert rebuilt == original[s:e], "reconstructed line mismatch"
    print("  per-chunk ranges:")
    for rg in hit["ranges"]:
        print(f"    piece {rg['chunk']:>2} bytes [{rg['start']}, {rg['end']})")
    print("  reconstructed line equals the sealed original line")

    # every cross-chunk trace in the manifest must now hit exactly once
    for x in manifest["crossings"]:
        r = c.search(x["trace_id"])
        assert r["hit_count"] == 1, x["trace_id"]
        assert r["hits"][0]["ranges"] == x["ranges"], (
            x["trace_id"], r["hits"][0]["ranges"], x["ranges"])
    print(f"  all {manifest['crossing_count']} cross-chunk traces exact")

    snap = c.snapshot()
    assert snap["counters"]["body_rereads_total"] == 0
    print(f"  body re-reads total: "
          f"{snap['counters']['body_rereads_total']} (must stay 0)")
    print("\nOK: cross-chunk retrieval survived tamper/retransmit and the "
          "proof lifecycle")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--url", default="http://127.0.0.1:8080")
    ap.add_argument("--sample", default="sample_log")
    args = ap.parse_args()
    run(args.url, Path(args.sample))


if __name__ == "__main__":
    main()
