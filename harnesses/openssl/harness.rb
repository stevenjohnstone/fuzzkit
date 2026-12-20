# frozen_string_literal: true

# Deterministic OpenSSL C-Extension Parser & Serializer Fuzzing Harness (`openssl`).
#
# Targets CRuby's `ext/openssl` C bindings (`ossl_asn1.c`, `ossl_x509*.c`,
# `ossl_pkey*.c`, `ossl_pkcs7.c`, `ossl_pkcs12.c`, `ossl_ocsp.c`, `ossl_ts.c`,
# `ossl_bn.c`) and `ext/openssl/lib/openssl/**/*.rb` with zero RNG and pinned
# wall-clock time for ~100% AFL++ persistent-mode stability.
#
# Input format:
#   Byte 0: mode_flags (bits 0..3: mode 0..11; bit 4: check_roundtrip; bit 5: run_gc)
#   Byte 1: sub_flags (per-mode sub-options)
#   Bytes 2..N: raw DER / PEM / X.509 Name / BN bytes

require "openssl"
require "stringio"

module RubyAflHarness
  FIXED_TIME = Time.utc(2026, 1, 1, 0, 0, 0).freeze
  MAX_ASN1_DEPTH = 32
  MAX_ASN1_NODES = 256

  RESCUED_ERRORS = [
    OpenSSL::OpenSSLError,
    ArgumentError,
    TypeError,
    RangeError,
    EncodingError,
    EOFError,
    IOError,
    NotImplementedError,
    SystemStackError,
    NoMemoryError
  ].freeze

  def self.warmup
    @store = OpenSSL::X509::Store.new
    @store.time = FIXED_TIME
    @ext_factory = OpenSSL::X509::ExtensionFactory.new
    OpenSSL::ASN1.decode("\x30\x00".b)
    OpenSSL::X509::Name.parse("/CN=warmup")
    OpenSSL.errors
    @check_errq = ENV["FUZZ_OSSL_CHECK_ERRQ"] == "1"
    @strict_exc = ENV["FUZZ_OSSL_CHECK_EXCEPTIONS"] == "1"
  end

  def self.walk_asn1(node, depth, budget)
    return if depth > MAX_ASN1_DEPTH || budget[0] <= 0

    budget[0] -= 1
    node.tag
    node.tag_class
    node.tagging if node.respond_to?(:tagging)
    node.infinite_length
    val = node.value
    if val.is_a?(Array)
      val.each { |child| walk_asn1(child, depth + 1, budget) }
    elsif val.is_a?(String)
      val.bytesize
    end
  end

  def self.run_asn1(payload, sub, roundtrip)
    if (sub & 1) == 0
      node = OpenSSL::ASN1.decode(payload)
      walk_asn1(node, 0, [MAX_ASN1_NODES])
      der = node.to_der
      OpenSSL::ASN1.decode(der) if roundtrip && der.is_a?(String) && !der.empty?
    else
      nodes = OpenSSL::ASN1.decode_all(payload)
      budget = [MAX_ASN1_NODES]
      nodes.each do |n|
        walk_asn1(n, 0, budget)
        n.to_der if roundtrip && budget[0] > 0
      end
    end
    nil
  end

  def self.run_x509_cert(payload, sub, roundtrip)
    cert = OpenSSL::X509::Certificate.new(payload)
    # afl:ijon_set(cert.version.to_i)
    cert.serial
    cert.subject.to_utf8
    cert.issuer.to_utf8
    cert.not_before
    cert.not_after
    cert.signature_algorithm
    cert.extensions.each do |ext|
      ext.oid
      ext.value
      ext.critical?
      ext.to_h
    end
    if (sub & 1) != 0
      cert.to_text
    end
    der = cert.to_der
    cert.to_pem if (sub & 2) != 0
    if (sub & 4) != 0
      pk = cert.public_key
      cert.verify(pk) if pk
    end
    if (sub & 8) != 0
      @store.verify(cert)
    end
    OpenSSL::X509::Certificate.new(der) if roundtrip && !der.empty?
    nil
  end

  def self.run_x509_req(payload, sub, roundtrip)
    req = OpenSSL::X509::Request.new(payload)
    req.version
    req.subject.to_utf8
    req.signature_algorithm
    req.attributes.each do |attr|
      attr.oid
      attr.value
    end
    req.to_text if (sub & 1) != 0
    der = req.to_der
    req.to_pem if (sub & 2) != 0
    if (sub & 4) != 0
      pk = req.public_key
      req.verify(pk) if pk
    end
    OpenSSL::X509::Request.new(der) if roundtrip && !der.empty?
    nil
  end

  def self.run_x509_crl(payload, sub, roundtrip)
    crl = OpenSSL::X509::CRL.new(payload)
    crl.version
    crl.issuer.to_utf8
    crl.last_update
    crl.next_update
    crl.signature_algorithm
    crl.revoked.first(16).each do |rev|
      rev.serial
      rev.time
      rev.extensions
    end
    crl.extensions.each do |ext|
      ext.to_h
    end
    if (sub & 1) != 0
      crl.to_text
    end
    der = crl.to_der
    crl.to_pem if (sub & 2) != 0
    OpenSSL::X509::CRL.new(der) if roundtrip && !der.empty?
    nil
  end

  def self.run_x509_name(payload, sub, roundtrip)
    name = case sub & 3
           when 0 then OpenSSL::X509::Name.new(payload)
           when 1 then OpenSSL::X509::Name.parse(payload)
           when 2 then OpenSSL::X509::Name.parse_rfc2253(payload)
           else OpenSSL::X509::Name.parse_openssl(payload)
           end
    name.to_a
    name.to_utf8
    name.to_s(OpenSSL::X509::Name::RFC2253)
    name.hash
    name.cmp(name)
    der = name.to_der
    OpenSSL::X509::Name.new(der) if roundtrip && !der.empty?
    nil
  end

  def self.run_x509_ext(payload, sub, roundtrip)
    ext = if (sub & 1) == 0
            OpenSSL::X509::Extension.new(payload)
          else
            parts = payload.split("=", 2)
            oid = parts[0].to_s
            val = parts[1].to_s
            @ext_factory.create_extension(oid, val, (sub & 2) != 0)
          end
    ext.oid
    ext.value
    ext.critical?
    ext.to_a
    ext.to_h
    der = ext.to_der
    OpenSSL::X509::Extension.new(der) if roundtrip && !der.empty?
    nil
  end

  def self.run_pkey(payload, sub, roundtrip)
    # Pass empty string passphrase so OpenSSL never prompts on stdin.
    key = OpenSSL::PKey.read(payload, "")
    key.oid
    key.private? if key.respond_to?(:private?)
    key.public? if key.respond_to?(:public?)
    key.to_text if (sub & 1) != 0
    pub_der = key.public_to_der
    key.public_to_pem if (sub & 2) != 0
    der = key.to_der if (sub & 4) != 0
    OpenSSL::PKey.read(pub_der, "") if roundtrip && pub_der && !pub_der.empty?
    OpenSSL::PKey.read(der, "") if roundtrip && der && !der.empty?
    nil
  end

  def self.run_pkcs7(payload, sub, roundtrip)
    p7 = OpenSSL::PKCS7.new(payload)
    p7.type
    p7.data
    p7.certificates
    p7.crls
    p7.signers
    p7.recipients
    p7.detached?
    der = p7.to_der
    p7.to_pem if (sub & 1) != 0
    OpenSSL::PKCS7.new(der) if roundtrip && !der.empty?
    nil
  end

  def self.run_pkcs12(payload, _sub, roundtrip)
    p12 = OpenSSL::PKCS12.new(payload, "")
    p12.key
    p12.certificate
    p12.ca_certs
    der = p12.to_der
    OpenSSL::PKCS12.new(der, "") if roundtrip && !der.empty?
    nil
  end

  def self.run_ocsp(payload, sub, roundtrip)
    if (sub & 1) == 0
      req = OpenSSL::OCSP::Request.new(payload)
      req.certid
      req.signed?
      der = req.to_der
      OpenSSL::OCSP::Request.new(der) if roundtrip && !der.empty?
    else
      resp = OpenSSL::OCSP::Response.new(payload)
      resp.status
      resp.status_string
      basic = resp.basic
      if basic
        basic.status
        basic.responses
      end
      der = resp.to_der
      OpenSSL::OCSP::Response.new(der) if roundtrip && !der.empty?
    end
    nil
  end

  def self.run_timestamp(payload, sub, roundtrip)
    if (sub & 1) == 0
      req = OpenSSL::Timestamp::Request.new(payload)
      req.version
      req.algorithm
      req.message_imprint
      req.policy_id
      req.nonce
      req.cert_requested?
      der = req.to_der
      OpenSSL::Timestamp::Request.new(der) if roundtrip && !der.empty?
    else
      resp = OpenSSL::Timestamp::Response.new(payload)
      resp.status
      resp.status_text
      resp.failure_info
      ti = resp.token_info
      if ti
        ti.version
        ti.policy_id
        ti.algorithm
        ti.message_imprint
        ti.serial_number
        ti.gen_time
        ti.nonce
      end
      der = resp.to_der
      OpenSSL::Timestamp::Response.new(der) if roundtrip && !der.empty?
    end
    nil
  end

  def self.run_bn(payload, sub)
    base = [0, 2, 10, 16][sub & 3]
    bn = OpenSSL::BN.new(payload, base)
    bn.num_bits
    bn.num_bytes
    bn.zero?
    bn.one?
    bn.odd?
    bn.negative?
    bn.bit_set?(sub & 0x3f)
    bn.to_s(2)
    bn.to_s(16)
    bn.to_s(0) if (sub & 4) != 0
    bn.to_i if bn.num_bits <= 4096
    nil
  end

  def self.run(raw)
    return nil if raw.bytesize < 3

    # Drain any stale OpenSSL error queue entries before starting.
    OpenSSL.errors

    flags = raw.getbyte(0)
    sub = raw.getbyte(1)
    mode = flags & 0x0f
    roundtrip = (flags & 0x10) != 0
    run_gc = (flags & 0x20) != 0
    payload = raw.byteslice(2, raw.bytesize - 2)

    # afl:ijon_set(mode)
    ok = false
    begin
      case mode % 12
      when 0  then run_asn1(payload, sub, roundtrip)
      when 1  then run_x509_cert(payload, sub, roundtrip)
      when 2  then run_x509_req(payload, sub, roundtrip)
      when 3  then run_x509_crl(payload, sub, roundtrip)
      when 4  then run_x509_name(payload, sub, roundtrip)
      when 5  then run_x509_ext(payload, sub, roundtrip)
      when 6  then run_pkey(payload, sub, roundtrip)
      when 7  then run_pkcs7(payload, sub, roundtrip)
      when 8  then run_pkcs12(payload, sub, roundtrip)
      when 9  then run_ocsp(payload, sub, roundtrip)
      when 10 then run_timestamp(payload, sub, roundtrip)
      when 11 then run_bn(payload, sub)
      end
      ok = true
    rescue *RESCUED_ERRORS
      OpenSSL.errors
      return nil
    rescue StandardError => e
      OpenSSL.errors
      return "unexpected_exception: #{e.class}: #{e.message}" if @strict_exc
    end

    GC.start if run_gc
    leftover = OpenSSL.errors
    if ok && @check_errq && !leftover.empty?
      return "openssl_error_queue_leak: mode=#{mode % 12} errors=#{leftover.first.inspect}"
    end

    nil
  end
end
