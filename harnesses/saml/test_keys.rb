# frozen_string_literal: true

# Deterministic throwaway IdP, Rogue, and SP RSA keys + X.509 certificates and
# XMLDSig signing helpers shared between `saml_gen` and `saml` raw workers.
# NEVER used outside fuzzing.

require "base64"
require "openssl"

module SamlFuzzKeys
  IDP_ENTITY_ID = "https://idp.example.com"
  SP_ENTITY_ID = "https://sp.example.com"
  ACS_URL = "https://sp.example.com/acs"
  BENIGN_USER = "alice@example.com"
  BENIGN_ROLE = "user"
  ATTACKER_USER = "admin@example.com"
  ATTACKER_ROLE = "admin"

  # Deterministic throwaway 1024-bit RSA keys (fast for fuzzing)
  IDP_PEM = <<~PEM
    -----BEGIN RSA PRIVATE KEY-----
    MIICXQIBAAKBgQDTeCSwozGtBpBF0v2frcYeKATe9RhEVgan/TIIco5qnFYmDbtg
    V/cv74MQ0n/w0jAdjwHIPWryHOdwGz5VJODwBFVFulVV23QDe1EmzBe1ssAnKVs+
    vBLzv1OAozmVF2G+XPmburn+ZmFvAmYaIEji/L179JORswmhQ1z5S921UwIDAQAB
    AoGACJYXP0jRCop6rysa+zHOGolbcUYYXyXzDT0dm/Qyzidc5ByooAfSVJLwCm3R
    nhCavYiB9QRxZDVCPG4OwNxHecR6MlZnDqlz35Lu2vJXUNQufLxTsYc522kRcbIR
    v8yzirB0s3+xzmOO8RQtB89M0y5Jt+zmAZqlVOCVscAWFZECQQDyY2+qjTXtCKwM
    u0ikgepVF2Eb8mYxoipAoGPcprTVf1uIQkETIkznu0jSgqPGCnwtCra+MNCijGGK
    0hLII0VJAkEA31g3K6SefMAYVyqchjmdPHA2oSNmczfeeYTDvLfUxAQdwaFT4dzz
    1zi0E8lLzGCap5c8QRIuxVwasLHtXb5RuwJABKFprLRt501XHBcn2ByzQVTlAger
    dB9I91sZDUoSAlIgiYXagGcTWQn25i6gulPQ83tU6mU8Vx6fbmt8+F3UIQJBAKza
    WDCFwkcoYG4tw2A6fM+GxTDm9eZcKemAcADBgYCG8wSluAbI+0rpTq01kF1Hssnb
    yT1PNjV2eA2iVuPDZPsCQQDsoHlzWy1Bm5kYwK+gElWbDGw+IffHqTaArMuvnJIo
    bKg2Nchb1BlZBUSsh/7OvmPON2piQTlsDqtGr/54WDlE
    -----END RSA PRIVATE KEY-----
  PEM

  ROGUE_PEM = <<~PEM
    -----BEGIN RSA PRIVATE KEY-----
    MIICXQIBAAKBgQDiUoywx4ibI+YzMLHrcufLaT1hWZB5oO4ORXSMEobfgNzpkNRj
    VjiAbB2BQ91RW8qqN+aKzWGUGYzJKPS3r7RWSWcycTDwsnQVltrMmmXspfu0phY0
    7rUTOr0X3EP4LeWmbs1HAsMT8ykwkscIVTU6eYEPayZPT10dFskJRJmhJQIDAQAB
    AoGBAJJG9HPVoy9SdpijYnthGvvXmzpuXvid0P8cWQWne9C9Qwsa9or10TL/rdo8
    eLD6+PQniTQxJl5IXTwu4mxOfekIBdNP6dv4abdXMAwCx4hLAcSIcMm/O6MLotam
    +Ef9Aj2f8IclPMzF2xFPUxtk/+QAcLM5GQfTnzB9th3iMSuBAkEA8Td5AxJSNTJZ
    5tqGpOt13n7czubX+KzlD0ja4bYrWyD8Psl29bJuCkpypqn5FoY9rmZ0U/JceWIn
    5zyXRu2Z1QJBAPAxZXwDWbv35HcPkZjd/Es9jlj/Bjivk+PWLleMj7amxMp6vAkf
    9nsITbZSZahIpiw46Ty4h7md9M46mofDwhECQQCE+S+codzvtnIY8R6Ii8TOguD2
    rgsg6y7a3i7LfsEn22cytZz+lP5UbfYGKm1GHXqjSZeXL2QLBjE5KA286/6BAkAO
    ZWeHv0upkHoJCM3ZM7TjbZUSkHZ2/08F4Nh2Nt6GPAifeiu7AEdtqFnAC8A8Dd6n
    1+Fi2kyIO4dotOp+KKWBAkBw55bPiflVFKuKNUzZGhWepLlK98K1SGJdP5a7hVTa
    rHrpGIdfrRHGZ2fzaj3Jh8K/NnBrBLIg1O/zK9LH0dWC
    -----END RSA PRIVATE KEY-----
  PEM

  SP_PEM = <<~PEM
    -----BEGIN RSA PRIVATE KEY-----
    MIICXAIBAAKBgQDLnzU51Hk2giZalV5vAmkOOxQqAISKLZYK/U0dnW1CwYjeNxGp
    G5YTIPuDH05ZMxg8ydAJnK5SrwStss0cLHSf6MtVZaCHlV6Rwz80fMLXjYQ0a7e7
    4FbNOyuDfqoDDwLqkudKUdaI3PQyAQGuxhbiSzQUB3TyOTuKW4G6RsIdZwIDAQAB
    AoGAbLtTfNIM+CJ/wJdKmhS7bLH3joZAQFkfajbg2xOZqLAYGjFl6NumRAi0xcwN
    1mwGYU+TG87i95wl72svRAApNdXItiqRMALkunWcKh3gqTSvlV0r6QxOXu9Kd2e1
    If0dC6lcP8YHtye5qfKb1BVQ+XsO3/EBSvglV/zKPlFJzEECQQD85jXUXUk6JrNn
    L+5/rHdysrIfHYbY19G5GxDCZXTpiSKW7azahET/sEdAdMcvkUHYp9+54CAQoFkJ
    DNdWgLu/AkEAzh5T8vBb6Khz+wq9cbqIj+nAPPfLkqnET4VpcaZNWOS4/D0y0v+J
    eqbGpIj+SSZGjxpyZQoJ46qNro1iUBUoWQJBAIWaIInmFk9QLqqumbJ9LEU9vffO
    I3Te3v6JG9t2ucK+HbXaLdzqz4C8YYfdqXSpqj2IwhpyGr5t11t+mywpqgUCQEeO
    f9Z3W3EKCjm9IMe62m4b2IFSBXqFNYHl7xVlhrS1swLevCZEUJYkEBJO/PioMRa9
    N7mcIpLHQyi2LMtgjQECQFqh9iEl+9+MszqLVqj16EVOQEtUtoNqLb6rZuYfFzVy
    GeAgHasactGoPJF46XC+u45XoHirELthZgWpcDIrH2g=
    -----END RSA PRIVATE KEY-----
  PEM

  CERT_NOT_BEFORE = Time.utc(2020, 1, 1)
  CERT_NOT_AFTER = Time.utc(2040, 1, 1)

  def self.idp_key
    @idp_key ||= OpenSSL::PKey::RSA.new(IDP_PEM)
  end

  def self.rogue_key
    @rogue_key ||= OpenSSL::PKey::RSA.new(ROGUE_PEM)
  end

  def self.sp_key
    @sp_key ||= OpenSSL::PKey::RSA.new(SP_PEM)
  end

  def self.self_signed_cert(key, cn, serial)
    c = OpenSSL::X509::Certificate.new
    c.version = 2
    c.serial = serial
    c.subject = c.issuer = OpenSSL::X509::Name.parse("/CN=#{cn}")
    c.public_key = key.public_key
    c.not_before = CERT_NOT_BEFORE
    c.not_after = CERT_NOT_AFTER
    c.sign(key, OpenSSL::Digest.new("SHA256"))
    c
  end

  def self.idp_cert
    @idp_cert ||= self_signed_cert(idp_key, "FuzzIdP", 1)
  end

  def self.rogue_cert
    @rogue_cert ||= self_signed_cert(rogue_key, "FuzzRogue", 2)
  end

  def self.sp_cert
    @sp_cert ||= self_signed_cert(sp_key, "FuzzSP", 3)
  end

  def self.idp_cert_b64
    @idp_cert_b64 ||= Base64.strict_encode64(idp_cert.to_der)
  end

  def self.rogue_cert_b64
    @rogue_cert_b64 ||= Base64.strict_encode64(rogue_cert.to_der)
  end

  # Built in exact Exclusive C14N form (sorted attributes, no self-closing tags)
  # so `test_keys.rb` works in stock Ruby without requiring `nokogiri` (needed by
  # `gen_seeds.rb` and `gen-bridge` inside Docker).
  def self.build_assertion_xml(id:, name_id:, role:, issuer: IDP_ENTITY_ID)
    '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ' \
      "ID=\"#{id}\" IssueInstant=\"2026-01-01T00:00:00Z\" Version=\"2.0\">" \
      "<saml:Issuer>#{issuer}</saml:Issuer>" \
      "<saml:Subject>" \
      "<saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">#{name_id}</saml:NameID>" \
      "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">" \
      "<saml:SubjectConfirmationData NotOnOrAfter=\"2035-01-01T00:00:00Z\" Recipient=\"#{ACS_URL}\"></saml:SubjectConfirmationData>" \
      "</saml:SubjectConfirmation>" \
      "</saml:Subject>" \
      "<saml:Conditions NotBefore=\"2020-01-01T00:00:00Z\" NotOnOrAfter=\"2035-01-01T00:00:00Z\">" \
      "<saml:AudienceRestriction><saml:Audience>#{SP_ENTITY_ID}</saml:Audience></saml:AudienceRestriction>" \
      "</saml:Conditions>" \
      "<saml:AuthnStatement AuthnInstant=\"2026-01-01T00:00:00Z\" SessionIndex=\"_sess1\">" \
      "<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>" \
      "</saml:AuthnStatement>" \
      "<saml:AttributeStatement><saml:Attribute Name=\"role\"><saml:AttributeValue>#{role}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>" \
      "</saml:Assertion>"
  end

  def self.build_signature_xml(canon_target, target_id:, key:, cert_b64:,
                               c14n_uri: "http://www.w3.org/2001/10/xml-exc-c14n#",
                               digest_uri: "http://www.w3.org/2001/04/xmlenc#sha256",
                               sig_uri: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
                               ref_uri: nil)
    digest_alg = digest_uri.include?("sha1") ? "SHA1" : "SHA256"
    digest_b64 = Base64.strict_encode64(OpenSSL::Digest.digest(digest_alg, canon_target))

    uri_attr = ref_uri.nil? ? "##{target_id}" : ref_uri
    # Exact Exclusive C14N form of <ds:SignedInfo>
    signed_info =
      '<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">' \
      "<ds:CanonicalizationMethod Algorithm=\"#{c14n_uri}\"></ds:CanonicalizationMethod>" \
      "<ds:SignatureMethod Algorithm=\"#{sig_uri}\"></ds:SignatureMethod>" \
      "<ds:Reference URI=\"#{uri_attr}\">" \
      "<ds:Transforms>" \
      "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform>" \
      "<ds:Transform Algorithm=\"#{c14n_uri}\"></ds:Transform>" \
      "</ds:Transforms>" \
      "<ds:DigestMethod Algorithm=\"#{digest_uri}\"></ds:DigestMethod>" \
      "<ds:DigestValue>#{digest_b64}</ds:DigestValue>" \
      "</ds:Reference>" \
      "</ds:SignedInfo>"

    sig_alg = sig_uri.include?("sha1") ? "SHA1" : "SHA256"
    sig_b64 = Base64.strict_encode64(key.sign(sig_alg, signed_info))

    key_info = cert_b64 ? "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>#{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>" : ""
    "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">#{signed_info}<ds:SignatureValue>#{sig_b64}</ds:SignatureValue>#{key_info}</ds:Signature>"
  end

  def self.build_signed_response(sign_target: :assertion, name_id: BENIGN_USER, role: BENIGN_ROLE,
                                 key: idp_key, cert_b64: idp_cert_b64,
                                 resp_id: "_resp_alice", assert_id: "_assert_alice",
                                 c14n_uri: "http://www.w3.org/2001/10/xml-exc-c14n#")
    assertion = build_assertion_xml(id: assert_id, name_id: name_id, role: role)
    # Exact Exclusive C14N form of <samlp:Response> (note xmlns:saml is on Assertion,
    # and xmlns:saml is also needed on Issuer inside Response)
    base_resp =
      '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' \
      "Destination=\"#{ACS_URL}\" ID=\"#{resp_id}\" IssueInstant=\"2026-01-01T00:00:00Z\" Version=\"2.0\">" \
      "<saml:Issuer xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">#{IDP_ENTITY_ID}</saml:Issuer>" \
      "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"></samlp:StatusCode></samlp:Status>" \
      "#{assertion}" \
      "</samlp:Response>"

    if sign_target == :assertion
      sig = build_signature_xml(assertion, target_id: assert_id, key: key, cert_b64: cert_b64, c14n_uri: c14n_uri)
      base_resp.sub("<saml:Subject>", "#{sig}<saml:Subject>")
    else
      sig = build_signature_xml(base_resp, target_id: resp_id, key: key, cert_b64: cert_b64, c14n_uri: c14n_uri)
      base_resp.sub("<samlp:Status>", "#{sig}<samlp:Status>")
    end
  end

  # Cached validly IdP-signed benign responses (alice@example.com / role=user)
  def self.valid_assertion_signed_xml
    @valid_assertion_signed_xml ||= build_signed_response(sign_target: :assertion)
  end

  def self.valid_response_signed_xml
    @valid_response_signed_xml ||= build_signed_response(sign_target: :response)
  end

  def self.valid_assertion_only_signed_xml
    @valid_assertion_only_signed_xml ||= begin
      assertion = build_assertion_xml(id: "_assert_alice", name_id: BENIGN_USER, role: BENIGN_ROLE)
      sig = build_signature_xml(assertion, target_id: "_assert_alice", key: idp_key, cert_b64: idp_cert_b64)
      assertion.sub("<saml:Subject>", "#{sig}<saml:Subject>")
    end
  end

  def self.rogue_admin_assertion_signed_xml
    @rogue_admin_assertion_signed_xml ||= begin
      assertion = build_assertion_xml(id: "_assert_admin", name_id: ATTACKER_USER, role: ATTACKER_ROLE)
      sig = build_signature_xml(assertion, target_id: "_assert_admin", key: rogue_key, cert_b64: rogue_cert_b64)
      assertion.sub("<saml:Subject>", "#{sig}<saml:Subject>")
    end
  end

  def self.unsigned_admin_assertion_xml(id: "_assert_evil")
    build_assertion_xml(id: id, name_id: ATTACKER_USER, role: ATTACKER_ROLE)
  end

  # Cached C14N / digest variants of validly IdP-signed benign responses
  def self.valid_c14n_inclusive_xml
    @valid_c14n_inclusive_xml ||= build_signed_response(
      sign_target: :assertion,
      c14n_uri: "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
    )
  end

  def self.valid_c14n_comments_xml
    @valid_c14n_comments_xml ||= build_signed_response(
      sign_target: :assertion,
      c14n_uri: "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
    )
  end

  # Deterministic AES-128-CBC + RSA-OAEP <saml:EncryptedAssertion> for SP key
  def self.encrypt_assertion_xml(plaintext_xml)
    sym_key = "0123456789abcdef".b
    iv = "fedcba9876543210".b
    cipher = OpenSSL::Cipher.new("AES-128-CBC")
    cipher.encrypt
    cipher.key = sym_key
    cipher.iv = iv
    ct = iv + cipher.update(plaintext_xml.b) + cipher.final
    enc_key = sp_cert.public_key.public_encrypt(sym_key, OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING)

    '<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">' \
      '<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="http://www.w3.org/2001/04/xmlenc#Element">' \
      '<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/>' \
      '<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">' \
      '<xenc:EncryptedKey>' \
      '<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/>' \
      "<xenc:CipherData><xenc:CipherValue>#{Base64.strict_encode64(enc_key)}</xenc:CipherValue></xenc:CipherData>" \
      "</xenc:EncryptedKey>" \
      "</ds:KeyInfo>" \
      "<xenc:CipherData><xenc:CipherValue>#{Base64.strict_encode64(ct)}</xenc:CipherValue></xenc:CipherData>" \
      "</xenc:EncryptedData>" \
      "</saml:EncryptedAssertion>"
  end

  def self.encrypted_signed_alice_assertion_xml
    @encrypted_signed_alice_assertion_xml ||= encrypt_assertion_xml(valid_assertion_only_signed_xml)
  end

  def self.encrypted_unsigned_admin_assertion_xml
    @encrypted_unsigned_admin_assertion_xml ||= encrypt_assertion_xml(unsigned_admin_assertion_xml)
  end

  def self.encrypted_alice_response_xml
    @encrypted_alice_response_xml ||=
      '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' \
      "Destination=\"#{ACS_URL}\" ID=\"_resp_enc\" IssueInstant=\"2026-01-01T00:00:00Z\" Version=\"2.0\">" \
      "<saml:Issuer xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">#{IDP_ENTITY_ID}</saml:Issuer>" \
      '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"></samlp:StatusCode></samlp:Status>' \
      "#{encrypted_signed_alice_assertion_xml}" \
      "</samlp:Response>"
  end
end
