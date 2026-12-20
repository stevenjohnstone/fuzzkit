#!/usr/bin/env python3
"""Persistent, sandboxed, in-memory Python zipfile differential oracle.

Protocol (stdin -> stdout):
  Request:  4-byte big-endian length N, followed by N raw ZIP bytes.
  Response: 1 newline-terminated JSON object:
            {"ok": true, "entries": [[name_b64, size, data_b64], ...]}
            or {"ok": false}
Never touches the filesystem (io.BytesIO only), enforces 512 MiB RLIMIT_AS,
1s per-input alarm, MAX_ENTRIES, and bounded reads per entry.
"""

import base64
import io
import json
import resource
import signal
import struct
import sys
import zipfile

MAX_ENTRIES = 32
MAX_ENTRY_BYTES = 65536
MAX_TOTAL_BYTES = 131072

try:
    limit = 512 * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
except Exception:
    pass


class _Timeout(Exception):
    pass


def _alarm_handler(_signum, _frame):
    raise _Timeout()


signal.signal(signal.SIGALRM, _alarm_handler)


def parse_zip(raw: bytes) -> dict:
    try:
        signal.alarm(1)
        entries = []
        total = 0
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ENTRIES:
                return {"ok": False}
            for info in infos:
                # Skip encrypted entries (Python zipfile does not support AES-99)
                if info.flag_bits & 0x1:
                    return {"ok": False}
                if info.is_dir():
                    data = b""
                else:
                    if info.file_size > MAX_ENTRY_BYTES or total + info.file_size > MAX_TOTAL_BYTES:
                        return {"ok": False}
                    with zf.open(info, "r") as fp:
                        data = fp.read(MAX_ENTRY_BYTES + 1)
                    if len(data) > MAX_ENTRY_BYTES:
                        return {"ok": False}
                    total += len(data)
                    if total > MAX_TOTAL_BYTES:
                        return {"ok": False}
                entries.append([
                    base64.b64encode(info.filename.encode("utf-8", "surrogateescape")).decode("ascii"),
                    info.file_size,
                    base64.b64encode(data).decode("ascii"),
                ])
        return {"ok": True, "entries": entries}
    except Exception:
        return {"ok": False}
    finally:
        signal.alarm(0)


def main() -> None:
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    while True:
        hdr = stdin.read(4)
        if not hdr or len(hdr) < 4:
            break
        (n,) = struct.unpack(">I", hdr)
        raw = stdin.read(n) if n > 0 else b""
        if len(raw) < n:
            break
        resp = parse_zip(raw)
        stdout.write((json.dumps(resp, separators=(",", ":")) + "\n").encode("ascii"))
        stdout.flush()


if __name__ == "__main__":
    main()
