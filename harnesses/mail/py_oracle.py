#!/usr/bin/env python3
"""Persistent strict RFC 5322 / MIME email oracle for mikel/mail differential fuzzing.

Uses Python's `email.policy.default` headerregistry (`AddressHeader`, `ContentTypeHeader`)
and propagates all header-level `.defects` so differentials only trigger when Python
accepts the message and headers cleanly with zero defects.

Binary length-prefixed protocol over stdin/stdout:
  Request:  [u32_be raw_len][raw_bytes]
  Response: [u32_be resp_len][resp_bytes]
    where resp_bytes is:
      [u8 ok]              (1 if parsed cleanly, 0 on exception)
      [u8 defect_count]    (capped at 255; includes message, part, and header defects)
      [u8 is_multipart]    (0 or 1)
      [u8 reserved]
      [u16_be from_count]  followed by [u16_be len][addr_bytes] each
      [u16_be to_count]    followed by [u16_be len][addr_bytes] each
      [u16_be part_count]  (direct subparts if multipart, else 0)
"""

import email.parser
import email.policy
import struct
import sys


def read_exact(stream, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def extract_strict_addrs(msg, header_name):
    hdrs = msg.get_all(header_name, [])
    if not hdrs:
        return [], 0
    addrs = []
    defects = 0
    for h in hdrs:
        defects += len(getattr(h, "defects", ()))
        if "\ufffd" in str(h):
            defects += 1
        h_addrs = getattr(h, "addresses", None)
        if h_addrs is None:
            defects += 1
            continue
        for a in h_addrs:
            spec = getattr(a, "addr_spec", "")
            if spec and "@" in spec:
                addrs.append(spec.encode("utf-8", errors="surrogateescape"))
            else:
                defects += 1
    return addrs, defects


def parse_mail(raw_bytes):
    try:
        parser = email.parser.BytesParser(policy=email.policy.default)
        msg = parser.parsebytes(raw_bytes)
    except Exception:
        return struct.pack(">BBBBHHH", 0, 1, 0, 0, 0, 0, 0)

    defects = len(msg.defects)
    if len(msg.keys()) == 0:
        defects += 1

    ct_hdr = msg["Content-Type"]
    if ct_hdr is not None:
        defects += len(getattr(ct_hdr, "defects", ()))
        if "\ufffd" in str(ct_hdr):
            defects += 1

    from_addrs, d1 = extract_strict_addrs(msg, "From")
    to_addrs, d2 = extract_strict_addrs(msg, "To")
    defects += d1 + d2

    is_mp = 1 if msg.is_multipart() else 0
    part_count = 0
    if is_mp:
        subparts = msg.get_payload()
        if isinstance(subparts, list):
            part_count = len(subparts)
            for p in subparts:
                defects += len(p.defects)
        else:
            defects += 1

    out = bytearray()
    out.extend(
        struct.pack(
            ">BBBBHHH",
            1,
            min(defects, 255),
            is_mp,
            0,
            min(len(from_addrs), 65535),
            min(len(to_addrs), 65535),
            min(part_count, 65535),
        )
    )
    for a in from_addrs[:65535]:
        out.extend(struct.pack(">H", min(len(a), 65535)))
        out.extend(a[:65535])
    for a in to_addrs[:65535]:
        out.extend(struct.pack(">H", min(len(a), 65535)))
        out.extend(a[:65535])
    return bytes(out)


def main():
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    while True:
        hdr = read_exact(stdin, 4)
        if hdr is None:
            break
        raw_len = struct.unpack(">I", hdr)[0]
        raw_bytes = read_exact(stdin, raw_len)
        if raw_bytes is None:
            break
        resp = parse_mail(raw_bytes)
        stdout.write(struct.pack(">I", len(resp)))
        stdout.write(resp)
        stdout.flush()


if __name__ == "__main__":
    main()
