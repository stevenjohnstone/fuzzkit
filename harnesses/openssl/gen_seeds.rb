#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed generator for `campaigns/openssl.rb`.
# Synthesizes valid DER and PEM fixtures across all 12 OpenSSL parser modes.

require "fileutils"
require "openssl"

out_dir = ARGV[0] || abort("usage: gen_seeds.rb <out_dir>")
FileUtils.mkdir_p(out_dir)

# Deterministic-ish real OpenSSL objects for rich initial coverage
ec_key = OpenSSL::PKey::EC.generate("prime256v1")
fixed_time = Time.utc(2026, 1, 1, 0, 0, 0)

name = OpenSSL::X509::Name.parse("/C=US/O=Fuzz/CN=test.example")

cert = OpenSSL::X509::Certificate.new
cert.version = 2
cert.serial = 42
cert.subject = name
cert.issuer = name
cert.public_key = ec_key
cert.not_before = fixed_time - 3600
cert.not_after = fixed_time + 86_400
ef = OpenSSL::X509::ExtensionFactory.new
ef.subject_certificate = cert
ef.issuer_certificate = cert
ext_bc = ef.create_extension("basicConstraints", "CA:TRUE", true)
ext_san = ef.create_extension("subjectAltName", "DNS:test.example,IP:127.0.0.1", false)
cert.add_extension(ext_bc)
cert.add_extension(ext_san)
cert.sign(ec_key, OpenSSL::Digest.new("SHA256"))

req = OpenSSL::X509::Request.new
req.version = 0
req.subject = name
req.public_key = ec_key
req.sign(ec_key, OpenSSL::Digest.new("SHA256"))

crl = OpenSSL::X509::CRL.new
crl.version = 1
crl.issuer = name
crl.last_update = fixed_time - 3600
crl.next_update = fixed_time + 86_400
rev = OpenSSL::X509::Revoked.new
rev.serial = 7
rev.time = fixed_time - 100
crl.add_revoked(rev)
crl.sign(ec_key, OpenSSL::Digest.new("SHA256"))

p7 = OpenSSL::PKCS7.sign(cert, ec_key, "hello", [cert], OpenSSL::PKCS7::DETACHED)
p12 = OpenSSL::PKCS12.create("", "fuzz", ec_key, cert)

cid = OpenSSL::OCSP::CertificateId.new(cert, cert)
ocsp_req = OpenSSL::OCSP::Request.new
ocsp_req.add_certid(cid)

ocsp_basic = OpenSSL::OCSP::BasicResponse.new
ocsp_basic.add_status(cid, OpenSSL::OCSP::V_CERTSTATUS_GOOD, 0, nil, -300, 300, [])
ocsp_basic.sign(cert, ec_key, [cert])
ocsp_resp = OpenSSL::OCSP::Response.create(OpenSSL::OCSP::RESPONSE_STATUS_SUCCESSFUL, ocsp_basic)

ts_req = OpenSSL::Timestamp::Request.new
ts_req.algorithm = "SHA256"
ts_req.message_imprint = OpenSSL::Digest::SHA256.digest("hello")
ts_req.nonce = 12_345
ts_req.cert_requested = true

asn1_seq = OpenSSL::ASN1::Sequence.new([
  OpenSSL::ASN1::Integer.new(12_345),
  OpenSSL::ASN1::OctetString.new("abc"),
  OpenSSL::ASN1::ObjectId.new("1.2.840.113549.1.1.11"),
  OpenSSL::ASN1::UTF8String.new("hello"),
  OpenSSL::ASN1::Boolean.new(true),
  OpenSSL::ASN1::Null.new(nil)
]).to_der

entries = [
  [0, 0x10, 0, asn1_seq],
  [0, 0x10, 1, asn1_seq + asn1_seq],
  [0, 0x00, 0, cert.to_der],
  [1, 0x11, 0x0f, cert.to_der],
  [1, 0x11, 0x07, cert.to_pem],
  [2, 0x12, 0x07, req.to_der],
  [2, 0x12, 0x03, req.to_pem],
  [3, 0x13, 0x03, crl.to_der],
  [3, 0x13, 0x01, crl.to_pem],
  [4, 0x14, 0, name.to_der],
  [4, 0x14, 1, "/C=US/O=Fuzz/CN=test.example"],
  [4, 0x14, 2, "CN=test.example,O=Fuzz,C=US"],
  [4, 0x14, 3, "CN=test.example, O=Fuzz"],
  [5, 0x15, 0, ext_bc.to_der],
  [5, 0x15, 0, ext_san.to_der],
  [5, 0x15, 1, "subjectAltName=DNS:a.example,IP:127.0.0.1"],
  [6, 0x16, 0x07, ec_key.to_der],
  [6, 0x16, 0x03, ec_key.to_pem],
  [6, 0x16, 0x03, ec_key.public_to_der],
  [7, 0x17, 0x01, p7.to_der],
  [7, 0x17, 0x01, p7.to_pem],
  [8, 0x18, 0x00, p12.to_der],
  [9, 0x19, 0x00, ocsp_req.to_der],
  [9, 0x19, 0x01, ocsp_resp.to_der],
  [10, 0x1a, 0x00, ts_req.to_der],
  [11, 0x0b, 0x00, "\x00\x00\x00\x04\x7f\xff\xff\xff".b],
  [11, 0x0b, 0x01, "\xff\xfe\xfd\xfc".b],
  [11, 0x0b, 0x02, "123456789012345678901234567890"],
  [11, 0x0b, 0x03, "deadbeefcafe0123456789abcdef"]
]

entries.each_with_index do |(mode, flags, sub, body), idx|
  raw = [flags, sub].pack("CC") + body.b
  File.binwrite(File.join(out_dir, format("ossl_%02d_m%02d", idx + 1, mode)), raw)
end

puts "gen_seeds.rb: wrote #{entries.size} OpenSSL seed(s) into #{out_dir}"
