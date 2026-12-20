#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed generator for raw-byte JWT island in campaigns/jwt_hybrid.rb.

require "fileutils"
require "json"
require_relative "test_keys"

out_dir = ARGV[0] || raise("usage: gen_seeds.rb OUT_DIR")
FileUtils.mkdir_p(out_dir)

make_jwt = lambda do |hdr, body, alg|
  si = "#{JwtFuzzKeys.b64url(JSON.generate(hdr))}.#{JwtFuzzKeys.b64url(JSON.generate(body))}"
  sig = JwtFuzzKeys.sign_input(si, alg)
  "#{si}.#{JwtFuzzKeys.b64url(sig)}"
end

future = Time.now.to_i + 86_400
valid_claims = {
  "sub" => "user1", "iss" => "trusted", "aud" => "app",
  "exp" => future, "nbf" => Time.now.to_i - 60, "iat" => Time.now.to_i - 60, "jti" => "id-1"
}

# Pre-signed ES256 psychic signature (r=0, s=0) and DER-encoded ES256 signature probes
es_si = "#{JwtFuzzKeys.b64url(JSON.generate({ 'alg' => 'ES256', 'typ' => 'JWT' }))}.#{JwtFuzzKeys.b64url(JSON.generate(valid_claims))}"
es_psychic = "#{es_si}.#{JwtFuzzKeys.b64url("\x00".b * 64)}"
es_der_sig = JwtFuzzKeys.ec_private.sign("SHA256", es_si)
es_der_tok = "#{es_si}.#{JwtFuzzKeys.b64url(es_der_sig)}"

# RS256 -> HS256 algorithm confusion seed (HMAC with rsa_public PEM)
conf_si = "#{JwtFuzzKeys.b64url(JSON.generate({ 'alg' => 'HS256', 'typ' => 'JWT' }))}.#{JwtFuzzKeys.b64url(JSON.generate(valid_claims))}"
conf_tok = "#{conf_si}.#{JwtFuzzKeys.b64url(OpenSSL::HMAC.digest('SHA256', JwtFuzzKeys.rsa_public.to_pem, conf_si))}"

# x5c valid, revoked, and rogue seeds
x5c_valid = make_jwt.call({ "alg" => "RS256", "typ" => "JWT", "x5c" => [JwtFuzzKeys.cert_b64(JwtFuzzKeys.leaf_cert)] }, valid_claims, "RS256")
x5c_revoked = make_jwt.call({ "alg" => "RS256", "typ" => "JWT", "x5c" => [JwtFuzzKeys.cert_b64(JwtFuzzKeys.revoked_cert)] }, valid_claims, "RS256")
rogue_si = "#{JwtFuzzKeys.b64url(JSON.generate({ 'alg' => 'RS256', 'x5c' => [JwtFuzzKeys.cert_b64(JwtFuzzKeys.rogue_cert)] }))}.#{JwtFuzzKeys.b64url(JSON.generate(valid_claims))}"
x5c_rogue = "#{rogue_si}.#{JwtFuzzKeys.b64url(JwtFuzzKeys.rogue_key.sign('SHA256', rogue_si))}"

# Nested JWT seed (outer RS256 cty:JWT -> inner HS256)
inner_tok = make_jwt.call({ "alg" => "HS256", "typ" => "JWT" }, valid_claims, "HS256")
outer_si = "#{JwtFuzzKeys.b64url(JSON.generate({ 'alg' => 'RS256', 'cty' => 'JWT' }))}.#{JwtFuzzKeys.b64url(inner_tok)}"
nested_valid = "#{outer_si}.#{JwtFuzzKeys.b64url(JwtFuzzKeys.sign_input(outer_si, 'RS256'))}"

seeds = [
  # Mode 0: Valid signed tokens (HS256, RS256, ES256, JWKS, PS256, confusion, JWKS x5t, known_crit)
  [0x00 | (0 << 3), make_jwt.call({ "alg" => "HS256", "typ" => "JWT" }, valid_claims, "HS256")],
  [0x40 | (0 << 3), make_jwt.call({ "alg" => "HS256", "typ" => "JWT" }, valid_claims, "HS256")],
  [0x00 | (1 << 3), make_jwt.call({ "alg" => "RS256", "typ" => "JWT", "kid" => "rsa-1" }, valid_claims, "RS256")],
  [0x40 | (1 << 3), make_jwt.call({ "alg" => "RS256", "typ" => "JWT", "kid" => "rsa-1" }, valid_claims, "RS256")],
  [0x00 | (2 << 3), make_jwt.call({ "alg" => "ES256", "typ" => "JWT", "kid" => "ec-1" }, valid_claims, "ES256")],
  [0x00 | (2 << 3), es_psychic],
  [0x00 | (2 << 3), es_der_tok],
  [0x00 | (3 << 3), make_jwt.call({ "alg" => "RS256", "typ" => "JWT", "kid" => "rsa-1" }, valid_claims, "RS256")],
  [0x00 | (4 << 3), make_jwt.call({ "alg" => "PS256", "typ" => "JWT", "kid" => "rsa-1" }, valid_claims, "PS256")],
  [0x00 | (5 << 3), conf_tok],
  [0x00 | (6 << 3), make_jwt.call({ "alg" => "RS256", "typ" => "JWT", "x5t" => JwtFuzzKeys.leaf_x5t }, valid_claims, "RS256")],
  [0x00 | (7 << 3), make_jwt.call({ "alg" => "HS256", "typ" => "JWT", "crit" => ["exp"] }, valid_claims, "HS256")],
  [0x00 | (0 << 3), make_jwt.call({ "alg" => "none", "typ" => "JWT" }, valid_claims, "none")],

  # Mode 1: Signed fuzzed header + claims pairs
  [0x01 | (0 << 3), %({"alg":"HS256","typ":"JWT"}\x00{"sub":"user1","iss":"trusted","aud":"app","exp":#{future},"jti":"id-1"})],
  [0x01 | (1 << 3), %({"alg":"RS256","crit":["exp"]}\x00{"sub":"user1","iss":"trusted","aud":["app","x"],"exp":#{future},"jti":"id-2"})],

  # Mode 2: JWK / JWKS JSON (oct, RSA, EC, AKP/ML-DSA)
  [0x02, JSON.generate({ "kty" => "oct", "k" => JwtFuzzKeys.b64url("secret"), "kid" => "k1" })],
  [0x02, JSON.generate({ "keys" => [{ "kty" => "RSA", "kid" => "r1", "n" => JwtFuzzKeys.b64url("\x01\x02\x03\x04"), "e" => JwtFuzzKeys.b64url("\x01\x00\x01") }] })],
  [0x02, JSON.generate({ "kty" => "EC", "crv" => "P-256", "x" => JwtFuzzKeys.b64url("A" * 32), "y" => JwtFuzzKeys.b64url("B" * 32) })],
  [0x02, JSON.generate({ "kty" => "AKP", "alg" => "ML-DSA-44", "pub" => JwtFuzzKeys.b64url("P" * 32) })],

  # Mode 3: Unverified decode + EncodedToken
  [0x03, make_jwt.call({ "alg" => "HS256", "typ" => "JWT" }, valid_claims, "HS256")],

  # Mode 4: x5c certificate chain verification
  [0x04, x5c_valid],
  [0x44, x5c_valid],
  [0x04, x5c_revoked],
  [0x04, x5c_rogue],

  # Mode 5: Nested JWT verification
  [0x05, nested_valid],
  [0x45, nested_valid]
]

seeds.each_with_index do |(flags, body), idx|
  File.binwrite(File.join(out_dir, format("seed_%04d", idx + 1)), [flags].pack("C") + body.b)
end

puts "Generated #{seeds.size} jwt raw seeds in #{out_dir}"
