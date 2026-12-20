# frozen_string_literal: true

# SAML-Toolkits/ruby-saml Raw-Byte Fuzzing Harness (`:ruby_afl`).
#
# Targets `OneLogin::RubySaml` (`Response`, `SloLogoutrequest`, `SloLogoutresponse`,
# `IdpMetadataParser`, `XMLSecurity::SignedDocument`) with:
#   - Critical Authentication Bypass / XSW / Parser-Differential Oracle:
#     The deterministic test IdP ONLY EVER signs `alice@example.com` (`role=user`).
#     If `Response#is_valid?` returns true with ANY other `nameid`, ANY `"admin"`
#     attribute or `role != "user"`, an untrusted issuer, or expired conditions,
#     immediately crash with `saml_auth_bypass_*`.
#   - LogoutRequest / LogoutResponse signature-bypass oracle.
#   - IdpMetadataParser untrusted XML oracle.
#   - Unhandled-exception oracle & 100ms ReDoS/DoS time budget.
#
# Input format:
#   Byte 0: flags
#     - bits 0..1: mode
#         0 = Response#is_valid? (soft: true) + auth-bypass oracle
#         1 = SloLogoutrequest / SloLogoutresponse validation
#         2 = IdpMetadataParser#parse
#         3 = Response#is_valid? (soft: false, exception path + SP private_key)
#     - bit 2: want_assertions_signed (1 = require signed assertion)
#     - bit 3: want_messages_signed (1 = require signed response)
#     - bit 4: check_idp_cert_expiration
#   Bytes 1..N: raw SAML XML (base64-encoded automatically for ruby-saml APIs)

require "base64"
require "openssl"
require "stringio"
require "strscan"
require "nokogiri"
require "rexml/document"
require "onelogin/ruby-saml"

begin
  require "test_keys"
rescue LoadError
  require_relative "test_keys"
end

module RubyAflHarness
  def self.warmup
    @max_ms = ENV.fetch("FUZZ_SAML_MAX_MS", "100").to_f

    # Resolve SAML XSD schema from source tree (instrumented_lib_* only stages .rb files)
    # and memoize the compiled Nokogiri::XML::Schema so we don't re-parse XSDs per exec.
    schema_path = [
      File.expand_path("../../tmp/gems/ruby-saml/lib/schemas/saml-schema-protocol-2.0.xsd", __dir__),
      "/ruby-fuzzer/tmp/gems/ruby-saml/lib/schemas/saml-schema-protocol-2.0.xsd"
    ].find { |p| File.exist?(p) }
    if schema_path
      cached_schema = File.open(schema_path) { |f| Nokogiri::XML::Schema(f) }
      OneLogin::RubySaml::SamlMessage.define_singleton_method(:schema) { cached_schema }
    end

    @base_settings = build_settings(want_assertions_signed: false, want_messages_signed: false)

    # Sanity-check that our deterministic IdP-signed benign responses verify cleanly
    [SamlFuzzKeys.valid_assertion_signed_xml, SamlFuzzKeys.valid_response_signed_xml].each do |xml|
      resp = OneLogin::RubySaml::Response.new(Base64.strict_encode64(xml),
                                              settings: @base_settings, allowed_clock_drift: 5)
      unless resp.is_valid? && resp.nameid == SamlFuzzKeys::BENIGN_USER
        raise "warmup valid SAML response failed: errors=#{resp.errors.inspect} nameid=#{resp.nameid.inspect}"
      end
    end
  end

  def self.build_settings(want_assertions_signed:, want_messages_signed:, with_sp_key: false, check_cert_exp: false)
    s = OneLogin::RubySaml::Settings.new
    s.idp_entity_id = SamlFuzzKeys::IDP_ENTITY_ID
    s.sp_entity_id = SamlFuzzKeys::SP_ENTITY_ID
    s.assertion_consumer_service_url = SamlFuzzKeys::ACS_URL
    s.idp_cert = SamlFuzzKeys.idp_cert.to_pem
    s.soft = true
    s.security[:want_assertions_signed] = want_assertions_signed
    s.security[:want_messages_signed] = want_messages_signed
    s.security[:logout_requests_signed] = true
    s.security[:logout_responses_signed] = true
    s.security[:check_idp_cert_expiration] = check_cert_exp
    if with_sp_key
      s.certificate = SamlFuzzKeys.sp_cert.to_pem
      s.private_key = SamlFuzzKeys.sp_key.to_pem
    end
    s
  end

  def self.check_response_auth_invariants(resp)
    nid = resp.nameid
    if nid != SamlFuzzKeys::BENIGN_USER
      return "saml_auth_bypass_nameid: got=#{nid.inspect} expected=#{SamlFuzzKeys::BENIGN_USER.inspect}"
    end

    attrs = resp.attributes
    role = attrs["role"]
    if role != SamlFuzzKeys::BENIGN_ROLE
      return "saml_auth_bypass_role: got=#{role.inspect} attrs=#{attrs.to_h.inspect}"
    end

    attrs.to_h.each do |k, v|
      vals = Array(v).map(&:to_s)
      if vals.any? { |x| x.include?("admin") }
        return "saml_auth_bypass_admin_attr: #{k}=#{vals.inspect}"
      end
    end

    issuers = Array(resp.issuers).compact
    if issuers.any? { |iss| !iss.casecmp?(SamlFuzzKeys::IDP_ENTITY_ID) }
      return "saml_auth_bypass_issuer: #{issuers.inspect}"
    end

    noa = resp.not_on_or_after
    if noa && noa < Time.now.utc - 15
      return "saml_auth_bypass_expired: not_on_or_after=#{noa.inspect}"
    end

    nb = resp.not_before
    if nb && nb > Time.now.utc + 15
      return "saml_auth_bypass_not_before: not_before=#{nb.inspect}"
    end

    nil
  end

  def self.run_response(xml, flags, soft:)
    settings = build_settings(
      want_assertions_signed: (flags & 0x04) != 0,
      want_messages_signed: (flags & 0x08) != 0,
      with_sp_key: true,
      check_cert_exp: (flags & 0x10) != 0
    )
    settings.soft = soft
    b64 = Base64.strict_encode64(xml)
    resp = OneLogin::RubySaml::Response.new(b64, settings: settings, allowed_clock_drift: 5)
    valid = resp.is_valid?
    return check_response_auth_invariants(resp) if valid

    nil
  end

  def self.run_logout(xml)
    settings = build_settings(want_assertions_signed: false, want_messages_signed: false)
    b64 = Base64.strict_encode64(xml)

    # Exercise HTTP-Redirect signature verification with a bogus signature; must NEVER validate
    bad_params = {
      "SAMLRequest" => b64,
      "SigAlg" => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
      "Signature" => Base64.strict_encode64("invalid-signature")
    }
    req = OneLogin::RubySaml::SloLogoutrequest.new(b64, settings: settings, get_params: bad_params)
    return "saml_logout_req_bad_sig_accepted: nameid=#{req.nameid.inspect}" if req.is_valid?

    # Also exercise unsigned XML parsing path (no auth assertion)
    req_unsigned = OneLogin::RubySaml::SloLogoutrequest.new(b64, settings: settings)
    req_unsigned.is_valid?
    req_unsigned.nameid

    res = OneLogin::RubySaml::Logoutresponse.new(b64, settings)
    res.validate
    nil
  end

  def self.run_metadata(xml)
    parser = OneLogin::RubySaml::IdpMetadataParser.new
    parser.parse(xml)
    nil
  rescue ArgumentError => e
    return nil if e.message.include?("idp_metadata must contain an IDPSSODescriptor element")

    raise
  end

  def self.run(raw)
    return nil if raw.bytesize < 2

    flags = raw.getbyte(0)
    mode = flags & 0x03
    xml = raw.byteslice(1, raw.bytesize - 1)

    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    res = begin
      case mode
      when 0
        run_response(xml, flags, soft: true)
      when 1
        run_logout(xml)
      when 2
        run_metadata(xml)
      else
        run_response(xml, flags, soft: false)
      end
    rescue OneLogin::RubySaml::ValidationError, OneLogin::RubySaml::SettingError,
           OneLogin::RubySaml::HttpError, REXML::ParseException, REXML::UndefinedNamespaceException,
           Nokogiri::XML::SyntaxError,
           Encoding::CompatibilityError, Encoding::InvalidByteSequenceError, Encoding::UndefinedConversionError
      return nil
    rescue StandardError, SystemStackError => e
      # ruby-saml's XMLSecurity::BaseDocument.safe_load_xml raises plain StandardError
      # for rejected DOCTYPE and malformed XML
      if e.instance_of?(StandardError) &&
         (e.message.start_with?("Dangerous XML detected") || e.message.start_with?("There were XML errors when parsing"))
        return nil
      end

      return "mode#{mode}_unexpected_exception: #{e.class}: #{e.message} (#{e.backtrace&.first})"
    end
    elapsed_ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000.0

    return res if res

    if @max_ms > 0.0 && raw.bytesize <= 8192 && elapsed_ms > @max_ms
      return format("mode%d_slow_dos: %.1fms on %dB input", mode, elapsed_ms, raw.bytesize)
    end

    nil
  end
end
