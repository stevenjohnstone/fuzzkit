#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed generator for campaigns/mail.rb (RFC 5322 / MIME / RFC 2047 / RFC 2231).

require "fileutils"

out_dir = ARGV[0] || raise("usage: gen_seeds.rb OUT_DIR")
FileUtils.mkdir_p(out_dir)

seeds = [
  [0x01, "From: Alice <alice@example.com>\r\nTo: Bob <bob@example.org>\r\nSubject: Hello\r\nDate: Wed, 21 Oct 2015 07:28:00 +0000\r\nMessage-ID: <abc@example.com>\r\n\r\nHello world\r\n"],
  [0x00, "From: \"Quoted \\\"Name\\\"\" <a@example.com>, (comment) b@example.com\r\nTo: group: c@example.com, d@example.com;\r\nReply-To: r@example.com\r\n\r\nBody\r\n"],
  [0x01, "From: a@example.com\r\nSubject: =?UTF-8?B?SGVsbG8gV29ybGQ=?= =?ISO-8859-1?Q?caf=E9?=\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nHello=20=3D=0D=0AWorld\r\n"],
  [0x01, "From: a@example.com\r\nTo: b@example.com\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"B123\"\r\n\r\n--B123\r\nContent-Type: text/plain\r\n\r\nHi\r\n--B123\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"a.txt\"; filename*=utf-8''b.txt\r\nContent-Transfer-Encoding: base64\r\n\r\nSGVsbG8=\r\n--B123--\r\n"],
  [0x00, "From: a@example.com\r\nContent-Type: multipart/alternative; boundary=alt\r\n\r\n--alt\r\nContent-Type: text/plain\r\n\r\nplain\r\n--alt\r\nContent-Type: text/html\r\n\r\n<b>html</b>\r\n--alt--\r\n"],
  [0x00, "Received: from mail.example.com (192.0.2.1) by mx.example.org with ESMTP; Wed, 21 Oct 2015 07:28:00 -0000\r\nIn-Reply-To: <1@a>\r\nReferences: <1@a> <2@b>\r\nReturn-Path: <bounce@example.com>\r\nSender: s@example.com\r\n\r\nmsg\r\n"],
  [0x00, "From: \"a@evil.com\" <b@good.com>\r\nTo: c@example.com\r\n\r\nspoof test\r\n"],
  [0x00, "From: first@example.com\r\nFrom: second@example.com\r\nTo: t@example.com\r\n\r\ndup from\r\n"]
]

seeds.each_with_index do |(flags, body), idx|
  File.binwrite(File.join(out_dir, format("seed_%04d", idx + 1)), [flags].pack("C") + body.b)
end

puts "Generated #{seeds.size} mail seeds in #{out_dir}"
