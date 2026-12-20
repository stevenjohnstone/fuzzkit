# frozen_string_literal: true

# jwt/ruby-jwt Raw-Byte Fuzzing Harness (`:ruby_afl`).
#
# Targets `jwt/ruby-jwt` (`JWT.decode`, `JWT.encode`, `JWT::EncodedToken`,
# `JWT::EncodedNestedToken`, `JWT::X5cKeyFinder`, `JWT::JWK.import`, `JWT::JWK::Set`)
# with security oracles covering OWASP JWT threats & RFC 7515/7519/8725:
#   - Strict RFC 7515 base64url + independent OpenSSL reference signature check
#     (alg=none, RS256->HS256 key confusion, ECDSA psychic sigs, PS256, non-canonical
#     base64url/padding/NUL/trailing segment smuggling, signature malleability)
#   - Full claim-enforcement oracle (exp, nbf, iat, iss, aud, sub, jti, required_claims, known_crit)
#   - Untrusted JWK / JWKS import & verification oracle (RSA, EC, oct, AKP/ML-DSA, x5t, allow_nil_kid)
#   - Untrusted `x5c` certificate chain verification oracle (root CA + CRL revocation)
#   - Nested JWT (`cty: "JWT"`) multi-layer signature & claim oracle
#   - Unhandled-exception oracle (only JWT::DecodeError / JWT::EncodeError / JWT::JWKError allowed)
#   - ReDoS time budget (50ms on <= 4KB input)
#
# Input format:
#   Byte 0: flags
#     - bits 0..2: mode
#         0, 6, 7 = raw token verify
#         1       = sign fuzzed header/payload + verify all claims
#         2       = JWK/JWKS import + export + verify_key + thumbprint
#         3       = unverified decode + EncodedToken
#         4       = x5c certificate chain verification (JWT::X5cKeyFinder + CRL)
#         5       = nested JWT verification (JWT::EncodedNestedToken)
#     - bits 3..5: alg_idx (0=HS256, 1=RS256, 2=ES256, 3=JWKS, 4=PS256,
#                           5=RS256+HS256 confusion w/ rsa_public, 6=JWKS x5t, 7=HS256+known_crit)
#     - bit 6:     1 = enable strict claim verification
#     - bit 7:     1 = allow_nil_kid in JWKS mode
#   Bytes 1..N: raw token, `hdr_json\x00payload_json`, or JWK/JWKS JSON

require "base64"
require "digest"
require "json"
require "openssl"
require "stringio"
require "strscan"
require "jwt"

begin
  require "test_keys"
rescue LoadError
  require_relative "test_keys"
end

module RubyAflHarness
  STRICT_JWS_RE = /\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z/
  ALGS = %w[HS256 RS256 ES256 HS256 PS256 RS256 HS256 HS256].freeze

  def self.warmup
    JWT.configuration.deprecation_warnings = :silent
    @max_ms = ENV.fetch("FUZZ_JWT_MAX_MS", "50").to_f
    @jwks = JWT::JWK::Set.new([
      JWT::JWK.new(JwtFuzzKeys.rsa_private, kid: "rsa-1", x5t: JwtFuzzKeys.leaf_x5t),
      JWT::JWK.new(JwtFuzzKeys.ec_private, kid: "ec-1"),
      JWT::JWK.new(JwtFuzzKeys::HMAC_SECRET, kid: "hs-1"),
      JWT::JWK.new(JwtFuzzKeys.rsa_private, kid: "enc-1", use: "enc")
    ])
    @x5c_finder = JWT::X5cKeyFinder.new([JwtFuzzKeys.root_ca_cert], [JwtFuzzKeys.root_crl])
    @x5c_store = OpenSSL::X509::Store.new
    @x5c_store.purpose = OpenSSL::X509::PURPOSE_ANY
    @x5c_store.flags = OpenSSL::X509::V_FLAG_CRL_CHECK | OpenSSL::X509::V_FLAG_CRL_CHECK_ALL
    @x5c_store.add_cert(JwtFuzzKeys.root_ca_cert)
    @x5c_store.add_crl(JwtFuzzKeys.root_crl)

    tok = JWT.encode({ "sub" => "user1", "iss" => "trusted", "aud" => "app", "exp" => Time.now.to_i + 3600 },
                     JwtFuzzKeys::HMAC_SECRET, "HS256")
    JWT.decode(tok, JwtFuzzKeys::HMAC_SECRET, true, algorithm: "HS256")
  end

  def self.ref_verify_token?(token, alg, pubkey: nil)
    return false unless token.is_a?(String) && STRICT_JWS_RE.match?(token)

    h_b64, p_b64, s_b64 = token.split(".", 3)
    signing_input = "#{h_b64}.#{p_b64}"
    sig = Base64.urlsafe_decode64(s_b64)
    case alg
    when "HS256"
      return false if pubkey # Public key must NEVER validate an HMAC token

      expected = OpenSSL::HMAC.digest("SHA256", JwtFuzzKeys::HMAC_SECRET, signing_input)
      sig.bytesize == expected.bytesize && OpenSSL.fixed_length_secure_compare(sig, expected)
    when "RS256"
      (pubkey || JwtFuzzKeys.rsa_public).verify("SHA256", sig, signing_input)
    when "PS256"
      (pubkey || JwtFuzzKeys.rsa_public).verify_pss("SHA256", sig, signing_input,
                                                    salt_length: :auto, mgf1_hash: "SHA256")
    when "ES256"
      return false unless sig.bytesize == 64

      r = OpenSSL::BN.new(sig.byteslice(0, 32), 2)
      s = OpenSSL::BN.new(sig.byteslice(32, 32), 2)
      return false if r.zero? || s.zero?

      der = OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::Integer.new(r), OpenSSL::ASN1::Integer.new(s)]).to_der
      (pubkey || JwtFuzzKeys.ec_public).verify("SHA256", der, signing_input)
    else
      false
    end
  rescue StandardError
    false
  end

  def self.verify_claims_postcondition(payload, header, opts)
    return "claim_payload_not_hash: #{payload.class}" unless payload.is_a?(Hash)

    if opts[:verify_iss] && payload["iss"] != "trusted"
      return "claim_iss_bypass: #{payload['iss'].inspect}"
    end
    if opts[:verify_sub] && payload["sub"] != "user1"
      return "claim_sub_bypass: #{payload['sub'].inspect}"
    end
    if opts[:verify_aud]
      aud = payload["aud"]
      matched = aud == "app" || (aud.is_a?(Array) && aud.include?("app"))
      return "claim_aud_bypass: #{aud.inspect}" unless matched
    end
    if opts[:verify_expiration]
      exp = payload["exp"]
      if !exp.is_a?(Numeric) || exp <= Time.now.to_i - 5
        return "claim_exp_bypass: exp=#{exp.inspect}"
      end
    end
    if opts[:verify_not_before] && payload.key?("nbf")
      nbf = payload["nbf"]
      if !nbf.is_a?(Numeric) || nbf > Time.now.to_i + 5
        return "claim_nbf_bypass: nbf=#{nbf.inspect}"
      end
    end
    if opts[:verify_iat] && payload.key?("iat")
      iat = payload["iat"]
      return "claim_iat_bypass: iat=#{iat.inspect}" unless iat.is_a?(Numeric)
    end
    if opts[:verify_jti]
      jti = payload["jti"]
      return "claim_jti_bypass: jti=#{jti.inspect}" if jti.nil? || jti.to_s.strip.empty?
    end
    if opts[:required_claims]
      Array(opts[:required_claims]).each do |rc|
        return "claim_required_missing: #{rc}" unless payload.key?(rc.to_s)
      end
    end
    if opts[:known_crit] && header.is_a?(Hash) && header.key?("crit")
      crit = header["crit"]
      allowed = Array(opts[:known_crit]).map(&:to_s) | ["b64"]
      if !crit.is_a?(Array) || crit.empty? || !crit.all?(String) || !(crit - allowed).empty?
        return "claim_known_crit_bypass: crit=#{crit.inspect}"
      end
    end
    nil
  end

  def self.strict_claim_opts
    {
      verify_expiration: true,
      verify_not_before: true,
      verify_iat: true,
      verify_iss: true, iss: "trusted",
      verify_aud: true, aud: "app",
      verify_sub: true, sub: "user1",
      verify_jti: true,
      required_claims: ["exp"],
      known_crit: ["exp"]
    }
  end

  def self.key_and_opts(alg_idx, strict_claims, allow_nil_kid = false)
    opts = case alg_idx
           when 0
             [JwtFuzzKeys::HMAC_SECRET, { algorithm: "HS256", strict_base64url: true }]
           when 1
             [JwtFuzzKeys.rsa_public, { algorithm: "RS256", strict_base64url: true }]
           when 2
             [JwtFuzzKeys.ec_public, { algorithm: "ES256", strict_base64url: true }]
           when 3
             [nil, { algorithms: %w[RS256 ES256 HS256 PS256], jwks: @jwks,
                     allow_nil_kid: allow_nil_kid, strict_base64url: true }]
           when 4
             [JwtFuzzKeys.rsa_public, { algorithm: "PS256", strict_base64url: true }]
           when 5
             # Classic RS256->HS256 algorithm confusion scenario
             [JwtFuzzKeys.rsa_public, { algorithms: %w[RS256 HS256], strict_base64url: true }]
           when 6
             [nil, { algorithms: %w[RS256 ES256 HS256], jwks: @jwks,
                     key_fields: %i[kid x5t], allow_nil_kid: allow_nil_kid, strict_base64url: true }]
           else
             [JwtFuzzKeys::HMAC_SECRET, { algorithm: "HS256", strict_base64url: true, known_crit: ["exp"] }]
           end
    opts[1] = opts[1].merge(strict_claim_opts) if strict_claims
    opts
  end

  def self.run_raw_verify(payload, alg_idx, strict_claims, allow_nil_kid)
    key, opts = key_and_opts(alg_idx, strict_claims, allow_nil_kid)
    body, hdr = JWT.decode(payload, key, true, opts)

    unless STRICT_JWS_RE.match?(payload)
      return "noncanonical_jws_accepted(alg=#{hdr['alg'].inspect}): #{payload[0, 80].inspect}"
    end

    used_alg = [3, 5, 6].include?(alg_idx) ? hdr["alg"].to_s.upcase : ALGS[alg_idx]
    if alg_idx == 5 && used_alg != "RS256"
      return "alg_confusion_rsa_public_accepted_#{used_alg}: #{payload[0, 80].inspect}"
    end
    unless ref_verify_token?(payload, used_alg)
      return "signature_verification_bypass(alg=#{used_alg.inspect}): #{payload[0, 80].inspect}"
    end

    if strict_claims || alg_idx == 7
      claim_err = verify_claims_postcondition(body, hdr, opts)
      return claim_err if claim_err
    end
    nil
  end

  def self.run_signed_claims(payload, alg_idx)
    # Use deterministic signing algorithms (HS256/RS256) in live signing mode;
    # ES256 and PS256 are covered via pre-signed Mode 0 seeds.
    det_alg_idx = (alg_idx & 0x01) == 1 ? 1 : 0
    parts = payload.split("\x00".b, 2)
    if parts.size == 2
      hdr_json = parts[0]
      body_json = parts[1]
    else
      hdr_json = %({"alg":"#{ALGS[det_alg_idx]}","typ":"JWT"})
      body_json = parts[0]
    end
    alg = ALGS[det_alg_idx]
    signing_input = "#{JwtFuzzKeys.b64url(hdr_json)}.#{JwtFuzzKeys.b64url(body_json)}"
    sig = JwtFuzzKeys.sign_input(signing_input, alg)
    token = "#{signing_input}.#{JwtFuzzKeys.b64url(sig)}"

    key, opts = key_and_opts(det_alg_idx, true)
    body, hdr = JWT.decode(token, key, true, opts)
    verify_claims_postcondition(body, hdr, opts)
  end

  def self.run_jwk_import(payload)
    utf8 = payload.dup.force_encoding(Encoding::UTF_8)
    return nil unless utf8.valid_encoding?

    parsed = begin
      JSON.parse(utf8)
    rescue JSON::ParserError, EncodingError
      return nil
    end

    if parsed.is_a?(Hash) && parsed.key?("keys")
      set = JWT::JWK::Set.new(parsed)
      set.filter! { |k| !k[:kid].nil? }
    elsif parsed.is_a?(Hash)
      jwk = JWT::JWK.import(parsed)
      jwk.export
      jwk.verify_key
      jwk.thumbprint if jwk.respond_to?(:thumbprint)
    end
    nil
  end

  def self.run_unverified_and_encoded_token(payload)
    JWT.decode(payload, nil, false)
    tok = JWT::EncodedToken.new(payload, strict_base64url: true)
    tok.header
    tok.payload
    tok.signature
    nil
  end

  def self.run_x5c_verify(payload, strict_claims)
    opts = { algorithms: %w[RS256 ES256 HS256], strict_base64url: true }
    opts = opts.merge(strict_claim_opts) if strict_claims
    body, hdr = JWT.decode(payload, nil, true, opts) do |header|
      @x5c_finder.from(header["x5c"])
    end

    unless STRICT_JWS_RE.match?(payload)
      return "x5c_noncanonical_jws_accepted: #{payload[0, 80].inspect}"
    end

    x5c = hdr["x5c"]
    return "x5c_missing_or_empty_accepted: #{x5c.inspect}" unless x5c.is_a?(Array) && !x5c.empty?

    certs = x5c.map { |b64| OpenSSL::X509::Certificate.new(Base64.decode64(b64.to_s)) }
    ctx = OpenSSL::X509::StoreContext.new(@x5c_store, certs.first, certs[1..])
    return "x5c_untrusted_or_revoked_cert_accepted: #{ctx.error_string}" unless ctx.verify

    used_alg = hdr["alg"].to_s.upcase
    unless ref_verify_token?(payload, used_alg, pubkey: certs.first.public_key)
      return "x5c_signature_bypass(alg=#{used_alg.inspect})"
    end

    strict_claims ? verify_claims_postcondition(body, hdr, opts) : nil
  end

  def self.run_nested_token(payload, strict_claims)
    nested = JWT::EncodedNestedToken.new(payload)
    begin
      nested.unwrap_all(max_depth: 5)
    rescue JWT::DecodeError, JWT::TokenError
      nil
    end

    keys = [
      { key: JwtFuzzKeys.rsa_public, algorithm: "RS256" },
      { key: JwtFuzzKeys::HMAC_SECRET, algorithm: "HS256" }
    ]
    nested_claims = if strict_claims
                      {
                        exp: { leeway: 0 }, nbf: { leeway: 0 }, iat: { leeway: 0 },
                        iss: "trusted", aud: "app", sub: "user1", jti: true,
                        required: ["exp"], known_crit: ["exp"]
                      }
                    else
                      { known_crit: ["exp"] }
                    end
    tokens = nested.verify!(keys: keys, claims: nested_claims, max_depth: 5)

    return "nested_layer_count_mismatch: #{tokens.size}" unless tokens.size == 2

    outer_jwt = tokens[0].jwt
    inner_jwt = tokens[1].jwt
    unless ref_verify_token?(outer_jwt, "RS256")
      return "nested_outer_sig_bypass: #{outer_jwt[0, 80].inspect}"
    end
    unless ref_verify_token?(inner_jwt, "HS256")
      return "nested_inner_sig_bypass: #{inner_jwt[0, 80].inspect}"
    end

    inner = tokens.last
    post_opts = strict_claims ? strict_claim_opts : { known_crit: ["exp"] }
    verify_claims_postcondition(inner.payload, inner.header, post_opts)
  end

  def self.run(raw)
    return nil if raw.bytesize < 2

    flags = raw.getbyte(0)
    mode = flags & 0x07
    alg_idx = (flags >> 3) & 0x07
    strict_claims = (flags & 0x40) != 0
    allow_nil_kid = (flags & 0x80) != 0
    payload = raw.byteslice(1, raw.bytesize - 1)

    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    res = begin
      case mode
      when 0, 6, 7
        run_raw_verify(payload, alg_idx, strict_claims, allow_nil_kid)
      when 1
        run_signed_claims(payload, alg_idx)
      when 2
        run_jwk_import(payload)
      when 3
        run_unverified_and_encoded_token(payload)
      when 4
        run_x5c_verify(payload, strict_claims)
      else
        run_nested_token(payload, strict_claims)
      end
    rescue JWT::DecodeError, JWT::EncodeError, JWT::JWKError, JWT::TokenError,
           Encoding::CompatibilityError, Encoding::InvalidByteSequenceError, Encoding::UndefinedConversionError
      return nil
    rescue StandardError, SystemStackError => e
      return "mode#{mode}_unexpected_exception: #{e.class}: #{e.message} (#{e.backtrace&.first})"
    end
    elapsed_ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000.0

    return res if res

    if @max_ms > 0.0 && raw.bytesize <= 4096 && elapsed_ms > @max_ms
      return format("mode%d_slow_redos: %.1fms on %dB input", mode, elapsed_ms, raw.bytesize)
    end

    nil
  end
end
