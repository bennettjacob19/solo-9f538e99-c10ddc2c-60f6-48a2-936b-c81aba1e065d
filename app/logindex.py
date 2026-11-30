"""JSONL scanning and trace indexing primitives.

The sealed volume is UTF-8 JSONL: every record is one line, each line ends
with ``\\n``, every line is at most 64 KiB, and a line may cross at most one
boundary between two adjacent chunks. This module parses *one chunk at a
time* into raw newline-delimited segments and lets the persistence layer
classify the boundary segments from neighbour state, so the recovery service
never has to re-read a stored body file to answer a query.

A segment descriptor is a ``(start, end, data)`` tuple where ``end`` is
exclusive and ``data == chunk[start:end]``. A complete-line descriptor keeps
``end`` one past the terminating newline while ``data`` excludes it.
"""

from __future__ import annotations

import json

MAX_LINE_BYTES = 64 * 1024
NL = 0x0A


class LogLineError(ValueError):
    """Raised when a chunk structurally cannot be part of a JSONL volume."""


def scan_chunk(data: bytes) -> dict:
    """Split one chunk into its raw newline-delimited segments.

    Returns a dict with:

    * ``has_newline``: whether the chunk contains any ``\\n``;
    * ``ends_with_newline``: whether the last byte is ``\\n``;
    * ``first``: ``(start, end, data)`` for the bytes before the first
      newline, or ``None`` when the chunk starts with a newline (an empty,
      therefore malformed, line). When the chunk has no newline this is the
      whole chunk and is also returned as ``head``;
    * ``middle``: ``(start, end, line_bytes)`` for every fully enclosed line
      after the first newline up to the last one (``end`` includes the
      newline, ``line_bytes`` excludes it);
    * ``head``: trailing partial line after the last newline, or ``None``
      when the chunk ends on a newline boundary.

    Whether ``first`` is a complete line or a tail fragment continuing the
    previous chunk is decided by the caller from the left neighbour's
    ``ends_with_newline`` flag: a continuation always pairs with a left
    neighbour that did *not* end on a newline.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise LogLineError("chunk body must be bytes")
    data = bytes(data)
    n = len(data)
    if n == 0:
        raise LogLineError("log chunk must be non-empty")

    first_nl = data.find(b"\n")
    if first_nl == -1:
        whole = (0, n, data)
        return {
            "has_newline": False,
            "ends_with_newline": False,
            "first": whole,
            "middle": [],
            "head": whole,
        }

    first = None
    if first_nl > 0:
        first = (0, first_nl, data[:first_nl])

    middle: list[tuple[int, int, bytes]] = []
    pos = first_nl + 1
    while True:
        next_nl = data.find(b"\n", pos)
        if next_nl == -1:
            break
        middle.append((pos, next_nl + 1, data[pos:next_nl]))
        pos = next_nl + 1

    head = None
    if pos < n:
        head = (pos, n, data[pos:n])
    return {
        "has_newline": True,
        "ends_with_newline": data[-1] == NL,
        "first": first,
        "middle": middle,
        "head": head,
    }


def extract_trace_id(line: bytes) -> str | None:
    """Return the string ``trace_id`` of one JSONL line, else None.

    ``line`` must not include the trailing newline. Lines that exceed the
    64 KiB limit, are not valid UTF-8, are not a JSON object, or do not carry
    a string ``trace_id`` are ignored by the caller as malformed; this helper
    only reports *why* by returning None.
    """
    if len(line) + 1 > MAX_LINE_BYTES:
        return None
    try:
        text = line.decode("utf-8")
    except UnicodeDecodeError:
        return None
    try:
        obj = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(obj, dict):
        return None
    tid = obj.get("trace_id")
    if not isinstance(tid, str) or not tid:
        return None
    return tid


def join_fragments(head: bytes, tail: bytes) -> bytes:
    """Join a head fragment (end of chunk i) with a tail (start of i+1).

    The result is the complete line without its trailing newline. The
    newline itself lives at the end of the tail fragment's chunk.
    """
    return head + tail


def line_too_long(head: bytes, tail_with_newline_len: int) -> bool:
    """True if a joined cross-chunk line would exceed the 64 KiB limit.

    ``tail_with_newline_len`` is the tail fragment length plus one byte for
    the terminating newline that sits in the right chunk.
    """
    return len(head) + tail_with_newline_len > MAX_LINE_BYTES
