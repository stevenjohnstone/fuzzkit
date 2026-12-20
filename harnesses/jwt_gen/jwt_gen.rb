# frozen_string_literal: true

# Structure-aware BytecodeVM generator for `campaigns/jwt_hybrid.rb`.
# Synthesizes validly-signed (and intentionally semi-valid) JWTs, nested JWTs,
# x5c-chained JWTs, RS256->HS256 confusion probes, and JWK/JWKS JSON objects
# using deterministic keys shared with `harnesses/jwt/harness.rb`.

require "json"
begin
  require "test_keys"
rescue LoadError
  require_relative "../jwt/test_keys"
end

module JwtGen
  ALGS = %w[HS256 RS256 ES256 PS256 HS384 HS512 none NONE hs256].freeze
  KIDS = ["rsa-1", "ec-1", "hs-1", "enc-1", "", "../etc/passwd", nil].freeze
  CRIT_OPTS = [["exp"], ["b64"], ["unknown_crit"], [], "exp", 123].freeze

  class VM
    def initialize(bytes)
      @bytes = bytes.b
      @pos = 0
    end

    def next_byte
      return nil if @pos >= @bytes.bytesize

      b = @bytes.getbyte(@pos)
      @pos += 1
      b
    end

    def pick(arr)
      b = next_byte || 0
      arr[b % arr.size]
    end

    def build
      kind = (next_byte || 0) % 14
      case kind
      when 0, 1 then build_jwk
      when 2, 3, 4, 5 then build_signed_jwt
      when 6, 7, 8 then build_signed_claims_pair
      when 9, 10 then build_x5c_jwt
      when 11, 12 then build_nested_jwt
      else build_alg_confusion_jwt
      end
    end

    private

    def build_claim_value(tag)
      now = 1_797_400_000 # deterministic anchor near current epoch
      case tag % 12
      when 0 then now + 86_400
      when 1 then now - 86_400
      when 2 then "trusted"
      when 3 then "app"
      when 4 then "user1"
      when 5 then %w[app other]
      when 6 then (now + 3600).to_s
      when 7 then 1e300
      when 8 then -1
      when 9 then nil
      when 10 then true
      else { "nested" => "val" }
      end
    end

    def build_header_and_payload
      alg = pick(ALGS)
      hdr = { "alg" => alg, "typ" => "JWT" }
      kid = pick(KIDS)
      hdr["kid"] = kid unless kid.nil?
      hdr["x5t"] = JwtFuzzKeys.leaf_x5t if ((next_byte || 0) & 0x03) == 3
      hdr["crit"] = pick(CRIT_OPTS) if ((next_byte || 0) & 0x01) != 0

      payload = {}
      n_claims = ((next_byte || 3) % 7) + 1
      claim_names = %w[exp nbf iat iss aud sub jti role admin]
      n_claims.times do
        k = pick(claim_names)
        payload[k] = build_claim_value(next_byte || 0)
      end

      [alg, JSON.generate(hdr), JSON.generate(payload)]
    end

    def mutate_token(signing_input, s_b64)
      mut = (next_byte || 0) % 8
      case mut
      when 0, 1, 2, 3
        "#{signing_input}.#{s_b64}"
      when 4
        "#{signing_input}.#{s_b64}="
      when 5
        "#{signing_input}."
      when 6
        "#{signing_input}.#{s_b64}.extra"
      else
        " #{signing_input}.#{s_b64}\n"
      end
    end

    def build_signed_jwt
      alg, hdr_json, body_json = build_header_and_payload
      # Sign with deterministic algorithms (HS256/RS256) so AFL++ stability stays high;
      # hdr["alg"] can still be ES256/PS256/none/hs256 to probe algorithm confusion.
      sign_alg = alg == "RS256" ? "RS256" : "HS256"
      alg_bits = sign_alg == "RS256" ? 1 : 0
      mode_pick = (next_byte || 0) % 6
      alg_bits = 3 if mode_pick == 3 # JWKS
      alg_bits = 6 if mode_pick == 4 # JWKS x5t
      alg_bits = 7 if mode_pick == 5 # HS256 + known_crit
      strict_bit = ((next_byte || 0) & 0x01) << 6
      nil_kid_bit = ((next_byte || 0) & 0x01) << 7
      flags = 0x00 | (alg_bits << 3) | strict_bit | nil_kid_bit

      signing_input = "#{JwtFuzzKeys.b64url(hdr_json)}.#{JwtFuzzKeys.b64url(body_json)}"
      sig = JwtFuzzKeys.sign_input(signing_input, sign_alg)
      token = mutate_token(signing_input, JwtFuzzKeys.b64url(sig))

      [flags].pack("C") + token.b
    end

    def build_signed_claims_pair
      _alg, hdr_json, body_json = build_header_and_payload
      alg_bits = (next_byte || 0) % 2
      flags = 0x01 | (alg_bits << 3)
      [flags].pack("C") + hdr_json.b + "\x00".b + body_json.b
    end

    def build_x5c_jwt
      _alg, _hdr_json, body_json = build_header_and_payload
      variant = (next_byte || 0) % 5
      x5c, signer = case variant
                    when 0
                      [[JwtFuzzKeys.cert_b64(JwtFuzzKeys.leaf_cert)], JwtFuzzKeys.rsa_private]
                    when 1
                      [[JwtFuzzKeys.cert_b64(JwtFuzzKeys.leaf_cert), JwtFuzzKeys.cert_b64(JwtFuzzKeys.root_ca_cert)], JwtFuzzKeys.rsa_private]
                    when 2
                      [[JwtFuzzKeys.cert_b64(JwtFuzzKeys.revoked_cert)], JwtFuzzKeys.rsa_private]
                    when 3
                      [[JwtFuzzKeys.cert_b64(JwtFuzzKeys.rogue_cert)], JwtFuzzKeys.rogue_key]
                    else
                      [["not-a-cert"], JwtFuzzKeys.rsa_private]
                    end
      hdr = { "alg" => pick(%w[RS256 HS256 none]), "typ" => "JWT", "x5c" => x5c }
      signing_input = "#{JwtFuzzKeys.b64url(JSON.generate(hdr))}.#{JwtFuzzKeys.b64url(body_json)}"
      sig = signer.sign("SHA256", signing_input)
      token = mutate_token(signing_input, JwtFuzzKeys.b64url(sig))
      strict_bit = ((next_byte || 0) & 0x01) << 6
      [0x04 | strict_bit].pack("C") + token.b
    end

    def build_nested_jwt
      _alg, _hdr_json, body_json = build_header_and_payload
      inner_alg = pick(%w[HS256 RS256 none])
      inner_hdr = { "alg" => inner_alg, "typ" => "JWT" }
      inner_si = "#{JwtFuzzKeys.b64url(JSON.generate(inner_hdr))}.#{JwtFuzzKeys.b64url(body_json)}"
      inner_sig = JwtFuzzKeys.sign_input(inner_si, inner_alg == "RS256" ? "RS256" : "HS256")
      inner_tok = "#{inner_si}.#{JwtFuzzKeys.b64url(inner_sig)}"

      outer_hdr = { "alg" => "RS256", "cty" => pick(["JWT", "jwt", "JWT ", "text/plain"]) }
      outer_hdr["crit"] = pick(CRIT_OPTS) if ((next_byte || 0) & 0x01) != 0
      outer_si = "#{JwtFuzzKeys.b64url(JSON.generate(outer_hdr))}.#{JwtFuzzKeys.b64url(inner_tok)}"
      outer_sig = JwtFuzzKeys.sign_input(outer_si, "RS256")
      outer_tok = "#{outer_si}.#{JwtFuzzKeys.b64url(outer_sig)}"
      strict_bit = ((next_byte || 0) & 0x01) << 6
      [0x05 | strict_bit].pack("C") + outer_tok.b
    end

    def build_alg_confusion_jwt
      _alg, _hdr_json, body_json = build_header_and_payload
      hdr = { "alg" => "HS256", "typ" => "JWT" }
      signing_input = "#{JwtFuzzKeys.b64url(JSON.generate(hdr))}.#{JwtFuzzKeys.b64url(body_json)}"
      # Classic RS256->HS256 confusion: sign with RSA public key PEM as HMAC secret
      sig = OpenSSL::HMAC.digest("SHA256", JwtFuzzKeys.rsa_public.to_pem, signing_input)
      token = "#{signing_input}.#{JwtFuzzKeys.b64url(sig)}"
      [0x00 | (5 << 3)].pack("C") + token.b
    end

    def build_jwk
      kty = pick(%w[RSA EC oct AKP OKP bogus])
      jwk = case kty
            when "RSA"
              { "kty" => "RSA", "kid" => pick(KIDS).to_s, "n" => JwtFuzzKeys.b64url("\x01\x02\x03\x04"), "e" => JwtFuzzKeys.b64url("\x01\x00\x01") }
            when "EC"
              { "kty" => "EC", "crv" => pick(%w[P-256 P-384 P-521 secp256k1 bogus]), "x" => JwtFuzzKeys.b64url("A" * 32), "y" => JwtFuzzKeys.b64url("B" * 32) }
            when "oct"
              { "kty" => "oct", "k" => JwtFuzzKeys.b64url("secret-key") }
            when "AKP"
              { "kty" => "AKP", "alg" => pick(%w[ML-DSA-44 ML-DSA-65 ML-DSA-87 bogus]), "pub" => JwtFuzzKeys.b64url("P" * 32) }
            else
              { "kty" => kty, "kid" => "k1" }
            end
      obj = ((next_byte || 0) & 0x01) == 0 ? { "keys" => [jwk] } : jwk
      [0x02].pack("C") + JSON.generate(obj).b
    end
  end

  module_function

  def generate(raw)
    VM.new(raw.to_s.b).build
  end
end
