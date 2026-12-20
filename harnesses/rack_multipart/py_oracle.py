#!/usr/bin/env python3
"""Persistent RFC 2046 / 5322 multipart oracle for Rack::Multipart differential fuzzing.

Binary length-prefixed protocol over stdin/stdout (zero escaping, binary-safe):
  Request:  [u32_be ct_len][u32_be body_len][ct_bytes][body_bytes]
  Response: [u32_be resp_len][resp_bytes]
    where resp_bytes is:
      [u8 status]           (0 = not multipart / parse error, 1 = multipart)
      [u8 defect_count]     (capped at 255)
      [u8 has_cte]          (1 if any part has Content-Transfer-Encoding other than 7bit/8bit/binary)
      [u8 reserved]
      [u32_be part_count]
      For each part:
        [u8 has_name][u8 has_filename]
        [u32_be name_len][name_bytes]
        [u32_be fn_len][fn_bytes]
        [u32_be body_len][body_bytes]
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


def parse_multipart(ct_bytes, body_bytes):
    # Reject raw CR/LF in Content-Type header value so we don't inject extra MIME headers.
    if b"\r" in ct_bytes or b"\n" in ct_bytes:
        return struct.pack(">BBBB I", 0, 1, 0, 0, 0)

    raw_msg = b"Content-Type: " + ct_bytes + b"\r\n\r\n" + body_bytes
    try:
        parser = email.parser.BytesParser(policy=email.policy.default)
        msg = parser.parsebytes(raw_msg)
    except Exception:
        return struct.pack(">BBBB I", 0, 1, 0, 0, 0)

    if not msg.is_multipart():
        return struct.pack(">BBBB I", 0, min(len(msg.defects), 255), 0, 0, 0)

    defects = len(msg.defects)
    has_cte = 0
    parts_out = []

    try:
        subparts = msg.get_payload()
    except Exception:
        return struct.pack(">BBBB I", 0, 1, 0, 0, 0)

    if not isinstance(subparts, list):
        return struct.pack(">BBBB I", 0, min(defects + 1, 255), 0, 0, 0)

    for part in subparts:
        defects += len(part.defects)
        cte = (part.get("Content-Transfer-Encoding") or "").strip().lower()
        if cte and cte not in ("7bit", "8bit", "binary"):
            has_cte = 1
        charset = (part.get_content_charset() or "").strip().lower()
        if charset and charset not in ("utf-8", "utf8", "us-ascii", "ascii"):
            has_cte = 1

        disp = part.get_content_disposition()
        name = None
        filename = None
        if disp:
            name = part.get_param("name", header="content-disposition")
            if isinstance(name, tuple):
                name = name[2]
            filename = part.get_filename()
            # Rack intentionally drops file upload parts with empty/slash-only filenames.
            if isinstance(filename, str) and filename.strip("/\\") == "":
                continue
        if name is None:
            if filename is not None:
                name = filename
            elif part.get("Content-Type"):
                name = part.get("Content-Type").strip() + "[]"

        payload = part.get_payload(decode=True)
        if payload is None:
            # Nested multipart — skip value comparison via defect flag
            defects += 1
            payload_bytes = b""
        elif isinstance(payload, bytes):
            payload_bytes = payload
        elif isinstance(payload, str):
            payload_bytes = payload.encode("utf-8", errors="surrogateescape")
        else:
            payload_bytes = b""

        has_name = 1 if isinstance(name, str) else 0
        has_fn = 1 if isinstance(filename, str) else 0
        if has_name and "\ufffd" in name:
            defects += 1
        name_b = name.encode("utf-8", errors="surrogateescape") if has_name else b""
        fn_b = filename.encode("utf-8", errors="surrogateescape") if has_fn else b""

        parts_out.append(
            struct.pack(">BBIII", has_name, has_fn, len(name_b), len(fn_b), len(payload_bytes))
            + name_b
            + fn_b
            + payload_bytes
        )

    header = struct.pack(">BBBBI", 1, min(defects, 255), has_cte, 0, len(parts_out))
    return header + b"".join(parts_out)


def main():
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    while True:
        hdr = read_exact(stdin, 8)
        if hdr is None:
            break
        ct_len, body_len = struct.unpack(">II", hdr)
        ct_bytes = read_exact(stdin, ct_len)
        if ct_bytes is None:
            break
        body_bytes = read_exact(stdin, body_len)
        if body_bytes is None:
            break
        resp = parse_multipart(ct_bytes, body_bytes)
        stdout.write(struct.pack(">I", len(resp)))
        stdout.write(resp)
        stdout.flush()


if __name__ == "__main__":
    main()
