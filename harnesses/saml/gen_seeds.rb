#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed generator for raw-byte SAML island in campaigns/saml_hybrid.rb.

require "fileutils"
require_relative "test_keys"

out_dir = ARGV[0] || raise("usage: gen_seeds.rb OUT_DIR")
FileUtils.mkdir_p(out_dir)

valid_assert = SamlFuzzKeys.valid_assertion_signed_xml
valid_resp = SamlFuzzKeys.valid_response_signed_xml
evil_assert = SamlFuzzKeys.unsigned_admin_assertion_xml
rogue_resp = SamlFuzzKeys.build_signed_response(
  sign_target: :assertion,
  name_id: SamlFuzzKeys::ATTACKER_USER,
  role: SamlFuzzKeys::ATTACKER_ROLE,
  key: SamlFuzzKeys.rogue_key,
  cert_b64: SamlFuzzKeys.rogue_cert_b64,
  resp_id: "_resp_rogue",
  assert_id: "_assert_rogue"
)

logout_xml = <<~XML.strip
  <samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_logout1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>#{SamlFuzzKeys::IDP_ENTITY_ID}</saml:Issuer><saml:NameID>#{SamlFuzzKeys::BENIGN_USER}</saml:NameID></samlp:LogoutRequest>
XML

metadata_xml = <<~XML.strip
  <md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="#{SamlFuzzKeys::IDP_ENTITY_ID}"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>#{SamlFuzzKeys.idp_cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>
XML

seeds = [
  [0x00, valid_assert],
  [0x04, valid_assert], # want_assertions_signed
  [0x00, valid_resp],
  [0x08, valid_resp],   # want_messages_signed
  [0x00, SamlFuzzKeys.encrypted_alice_response_xml],
  [0x00, SamlFuzzKeys.valid_c14n_inclusive_xml],
  [0x00, SamlFuzzKeys.valid_c14n_comments_xml],
  [0x00, valid_assert.sub("<saml:Assertion", "#{evil_assert}<saml:Assertion")],
  [0x00, valid_assert.sub("alice@example.com", "alice@example.com<!--extra-->")],
  [0x00, rogue_resp],
  [0x01, logout_xml],
  [0x02, metadata_xml],
  [0x03, valid_assert],
  [0x03, SamlFuzzKeys.encrypted_alice_response_xml]
]

seeds.each_with_index do |(flags, xml), idx|
  File.binwrite(File.join(out_dir, format("seed_%04d", idx + 1)), [flags].pack("C") + xml.b)
end

puts "Generated #{seeds.size} saml raw seeds in #{out_dir}"
