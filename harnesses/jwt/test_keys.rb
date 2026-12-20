# frozen_string_literal: true

# Deterministic throwaway test keys and X.509 certificates shared between
# jwt_gen (BytecodeVM), gen-bridge, and raw-byte jwt workers so generated
# tokens verify cleanly across both islands. NEVER used outside fuzzing.

require "openssl"

module JwtFuzzKeys
  HMAC_SECRET = "fuzz-hs-secret-key-32bytes-012345"

  RSA_PEM = <<~PEM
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

  ROOT_CA_PEM = <<~PEM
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

  EC_PEM = <<~PEM
    -----BEGIN EC PRIVATE KEY-----
    MHcCAQEEIKx2mkAfV+fotl3rAWZ/SY6RyBOSuTu2cxx00sGbddD3oAoGCCqGSM49
    AwEHoUQDQgAE7EB6fMNMKIjAWobCjIHQpXfG3eU0ObIogpdI0i3AgHU8uaIp3Pps
    tCNP0Meyl4RMRrzp+te9uLVgUh67KhkQeg==
    -----END EC PRIVATE KEY-----
  PEM

  CERT_NOT_BEFORE = Time.utc(2020, 1, 1)
  CERT_NOT_AFTER = Time.utc(2040, 1, 1)

  def self.rsa_private
    @rsa_private ||= OpenSSL::PKey::RSA.new(RSA_PEM)
  end

  def self.rsa_public
    @rsa_public ||= rsa_private.public_key
  end

  def self.root_ca_key
    @root_ca_key ||= OpenSSL::PKey::RSA.new(ROOT_CA_PEM)
  end

  def self.rogue_key
    @rogue_key ||= OpenSSL::PKey::RSA.new(ROGUE_PEM)
  end

  def self.ec_private
    @ec_private ||= OpenSSL::PKey::EC.new(EC_PEM)
  end

  def self.ec_public
    @ec_public ||= OpenSSL::PKey.read(ec_private.public_to_pem)
  end

  def self.root_ca_cert
    @root_ca_cert ||= begin
      c = OpenSSL::X509::Certificate.new
      c.version = 2
      c.serial = 1
      c.subject = OpenSSL::X509::Name.parse("/CN=FuzzRootCA")
      c.issuer = c.subject
      c.public_key = root_ca_key.public_key
      c.not_before = CERT_NOT_BEFORE
      c.not_after = CERT_NOT_AFTER
      ef = OpenSSL::X509::ExtensionFactory.new
      ef.subject_certificate = c
      ef.issuer_certificate = c
      c.add_extension(ef.create_extension("basicConstraints", "CA:TRUE", true))
      c.add_extension(ef.create_extension("keyUsage", "keyCertSign,cRLSign", true))
      c.sign(root_ca_key, OpenSSL::Digest.new("SHA256"))
      c
    end
  end

  def self.leaf_cert
    @leaf_cert ||= build_leaf_cert(serial: 2, cn: "FuzzLeaf", pubkey: rsa_public, issuer_cert: root_ca_cert, signer_key: root_ca_key)
  end

  def self.revoked_cert
    @revoked_cert ||= build_leaf_cert(serial: 3, cn: "FuzzRevoked", pubkey: rsa_public, issuer_cert: root_ca_cert, signer_key: root_ca_key)
  end

  def self.rogue_cert
    @rogue_cert ||= build_leaf_cert(serial: 99, cn: "FuzzRogue", pubkey: rogue_key.public_key, issuer_cert: nil, signer_key: rogue_key)
  end

  def self.root_crl
    @root_crl ||= begin
      crl = OpenSSL::X509::CRL.new
      crl.version = 1
      crl.issuer = root_ca_cert.subject
      crl.last_update = CERT_NOT_BEFORE
      crl.next_update = CERT_NOT_AFTER
      rev = OpenSSL::X509::Revoked.new
      rev.serial = revoked_cert.serial
      rev.time = CERT_NOT_BEFORE
      crl.add_revoked(rev)
      crl.sign(root_ca_key, OpenSSL::Digest.new("SHA256"))
      crl
    end
  end

  def self.build_leaf_cert(serial:, cn:, pubkey:, issuer_cert:, signer_key:)
    c = OpenSSL::X509::Certificate.new
    c.version = 2
    c.serial = serial
    c.subject = OpenSSL::X509::Name.parse("/CN=#{cn}")
    c.issuer = issuer_cert ? issuer_cert.subject : c.subject
    c.public_key = pubkey
    c.not_before = CERT_NOT_BEFORE
    c.not_after = CERT_NOT_AFTER
    c.sign(signer_key, OpenSSL::Digest.new("SHA256"))
    c
  end

  def self.cert_b64(cert)
    [cert.to_der].pack("m0")
  end

  def self.leaf_x5t
    @leaf_x5t ||= b64url(OpenSSL::Digest.digest("SHA1", leaf_cert.to_der))
  end

  def self.b64url(bytes)
    [bytes.b].pack("m0").tr("+/", "-_").delete("=")
  end

  def self.sign_input(signing_input, alg)
    case alg
    when "HS256"
      OpenSSL::HMAC.digest("SHA256", HMAC_SECRET, signing_input)
    when "HS384"
      OpenSSL::HMAC.digest("SHA384", HMAC_SECRET, signing_input)
    when "HS512"
      OpenSSL::HMAC.digest("SHA512", HMAC_SECRET, signing_input)
    when "RS256"
      rsa_private.sign("SHA256", signing_input)
    when "PS256"
      rsa_private.sign_pss("SHA256", signing_input, salt_length: :digest, mgf1_hash: "SHA256")
    when "ES256"
      der = ec_private.sign("SHA256", signing_input)
      asn = OpenSSL::ASN1.decode(der)
      r = asn.value[0].value.to_s(2).rjust(32, "\x00".b)[-32, 32]
      s = asn.value[1].value.to_s(2).rjust(32, "\x00".b)[-32, 32]
      r + s
    else
      "".b
    end
  end
end
