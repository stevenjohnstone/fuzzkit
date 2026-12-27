/*
 * Compact Bytecode-to-SAML XML Mutator Plugin (`libsaml_gen.so`)
 * for fuzzkit-libafl.
 *
 * Implements the shared `gen_render` C ABI loaded via `dlopen` by
 * `BytecodePluginMutator` in `engine/libafl/src/plugins.rs`:
 *
 *   size_t gen_render(const uint8_t *bc, size_t bc_len,
 *                     uint8_t *out, size_t max_out);
 *
 * Direct C port of `harnesses/saml_gen/saml_gen.rb`: starts from precomputed
 * legitimately IdP-signed SAML responses (matching `harnesses/saml/test_keys.rb`,
 * zero OpenSSL dependency at runtime) and applies 1..8 chained structural
 * XML/XMLDSig mutations driven by the input bytecode stream.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const char IDP_CERT_B64[] =
    "MIIBmDCCAQGgAwIBAgIBATANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQDDAdGdXp6SWRQMB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEw"
    "MTAwMDAwMFowEjEQMA4GA1UEAwwHRnV6eklkUDCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEA03gksKMxrQaQRdL9n63GHigE"
    "3vUYRFYGp/0yCHKOapxWJg27YFf3L++DENJ/8NIwHY8ByD1q8hzncBs+VSTg8ARVRbpVVdt0A3tRJswXtbLAJylbPrwS879TgKM5"
    "lRdhvlz5m7q5/mZhbwJmGiBI4vy9e/STkbMJoUNc+UvdtVMCAwEAATANBgkqhkiG9w0BAQsFAAOBgQDI07bSX/ulRvn2Zr11NMPO"
    "S+KOsfObe9l33qOZ8cRsIOO2kKhXVM+W3RRDV6PUWFxXTaqNb6tG9QqTOIotwEd5lg8qBtX7mUrPS8WHikv6Fjh3616Aj6BEt8TD"
    "lj5PSM4BuV9N4ANI+3+wmIgBospoeI/rE86WBpK0frzy223z8Q=="
;

static const char ROGUE_CERT_B64[] =
    "MIIBnDCCAQWgAwIBAgIBAjANBgkqhkiG9w0BAQsFADAUMRIwEAYDVQQDDAlGdXp6Um9ndWUwHhcNMjAwMTAxMDAwMDAwWhcNNDAw"
    "MTAxMDAwMDAwWjAUMRIwEAYDVQQDDAlGdXp6Um9ndWUwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAOJSjLDHiJsj5jMwsety"
    "58tpPWFZkHmg7g5FdIwSht+A3OmQ1GNWOIBsHYFD3VFbyqo35orNYZQZjMko9LevtFZJZzJxMPCydBWW2syaZeyl+7SmFjTutRM6"
    "vRfcQ/gt5aZuzUcCwxPzKTCSxwhVNTp5gQ9rJk9PXR0WyQlEmaElAgMBAAEwDQYJKoZIhvcNAQELBQADgYEAx6nImKlStsq2ZZlv"
    "QlQc2V6yJTN15MvAEfue9cQiHdUIka/+qEzUa2FlnxbA8QfkGJ/DJysysPEyDg9tN5F75tfZVVbj+4PG8wTbLRoGAhOVS8fo1K0L"
    "g6/OgPYOexY3QiRc7YwQB4KeSbOz/b1A3dT4zJG8RiKkLaxZtO3iISE="
;

static const char VALID_ASSERTION_SIGNED_XML[] =
    "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" Destination=\"https://sp.example.c"
    "om/acs\" ID=\"_resp_alice\" IssueInstant=\"2026-01-01T00:00:00Z\" Version=\"2.0\"><saml:Issuer xmlns:saml=\""
    "urn:oasis:names:tc:SAML:2.0:assertion\">https://idp.example.com</saml:Issuer><samlp:Status><samlp:Sta"
    "tusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"></samlp:StatusCode></samlp:Status><saml:A"
    "ssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_assert_alice\" IssueInstant=\"2026-01"
    "-01T00:00:00Z\" Version=\"2.0\"><saml:Issuer>https://idp.example.com</saml:Issuer><ds:Signature xmlns:d"
    "s=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">"
    "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Canonicalization"
    "Method><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"></ds:Signat"
    "ureMethod><ds:Reference URI=\"#_assert_alice\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.o"
    "rg/2000/09/xmldsig#enveloped-signature\"></ds:Transform><ds:Transform Algorithm=\"http://www.w3.org/20"
    "01/10/xml-exc-c14n#\"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/20"
    "01/04/xmlenc#sha256\"></ds:DigestMethod><ds:DigestValue>HkyCnts1cnZX1nTeHW5Vb6XifC08dICNNLNNy68k7lw=<"
    "/ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>w9QSrXhuivdWl8/6sCVy/2sfR4DBXPNQxo"
    "dCUm0vIBog+1zLA2aoQJxpao4iPoRac1zwiII7JWAzEqkqjvoJCfLzdqm7VfgoxGGiObSnXC2nkUFllYd9IXqamWCbkWf4S1RJqR"
    "suGb9T7x9wkKXTJSoT8BkxBPK4jtSjFkmogf4=</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certifica"
    "te>MIIBmDCCAQGgAwIBAgIBATANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQDDAdGdXp6SWRQMB4XDTIwMDEwMTAwMDAwMFoXDTQwM"
    "DEwMTAwMDAwMFowEjEQMA4GA1UEAwwHRnV6eklkUDCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEA03gksKMxrQaQRdL9n63GH"
    "igE3vUYRFYGp/0yCHKOapxWJg27YFf3L++DENJ/8NIwHY8ByD1q8hzncBs+VSTg8ARVRbpVVdt0A3tRJswXtbLAJylbPrwS879Tg"
    "KM5lRdhvlz5m7q5/mZhbwJmGiBI4vy9e/STkbMJoUNc+UvdtVMCAwEAATANBgkqhkiG9w0BAQsFAAOBgQDI07bSX/ulRvn2Zr11N"
    "MPOS+KOsfObe9l33qOZ8cRsIOO2kKhXVM+W3RRDV6PUWFxXTaqNb6tG9QqTOIotwEd5lg8qBtX7mUrPS8WHikv6Fjh3616Aj6BEt"
    "8TDlj5PSM4BuV9N4ANI+3+wmIgBospoeI/rE86WBpK0frzy223z8Q==</ds:X509Certificate></ds:X509Data></ds:KeyIn"
    "fo></ds:Signature><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:email"
    "Address\">alice@example.com</saml:NameID><saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2."
    "0:cm:bearer\"><saml:SubjectConfirmationData NotOnOrAfter=\"2035-01-01T00:00:00Z\" Recipient=\"https://sp"
    ".example.com/acs\"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject><saml:Con"
    "ditions NotBefore=\"2020-01-01T00:00:00Z\" NotOnOrAfter=\"2035-01-01T00:00:00Z\"><saml:AudienceRestricti"
    "on><saml:Audience>https://sp.example.com</saml:Audience></saml:AudienceRestriction></saml:Conditions"
    "><saml:AuthnStatement AuthnInstant=\"2026-01-01T00:00:00Z\" SessionIndex=\"_sess1\"><saml:AuthnContext><"
    "saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:Au"
    "thnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribut"
    "e Name=\"role\"><saml:AttributeValue>user</saml:AttributeValue></saml:Attribute></saml:AttributeStatem"
    "ent></saml:Assertion></samlp:Response>"
;

static const char VALID_RESPONSE_SIGNED_XML[] =
    "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" Destination=\"https://sp.example.c"
    "om/acs\" ID=\"_resp_alice\" IssueInstant=\"2026-01-01T00:00:00Z\" Version=\"2.0\"><saml:Issuer xmlns:saml=\""
    "urn:oasis:names:tc:SAML:2.0:assertion\">https://idp.example.com</saml:Issuer><ds:Signature xmlns:ds=\""
    "http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds"
    ":CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:CanonicalizationMet"
    "hod><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"></ds:Signature"
    "Method><ds:Reference URI=\"#_resp_alice\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/20"
    "00/09/xmldsig#enveloped-signature\"></ds:Transform><ds:Transform Algorithm=\"http://www.w3.org/2001/10"
    "/xml-exc-c14n#\"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04"
    "/xmlenc#sha256\"></ds:DigestMethod><ds:DigestValue>KfNjjTUj0TNVOfdkboG4DOn2Fp9gfZEaI+IR8MW7W48=</ds:D"
    "igestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>cepV/qSU/i0tacuvTSVYH2sjkwyjBtg4JfzouH8"
    "thD9Ex3EWXLra+h93ANgFG1jj65hpMFY6uNxKl4NzuMioa+idUId+UCp1rPxVTGvFqFziqmLXEGOQZdk/mhJNW2yyrooBugB+9u0"
    "vOrb8bzCvsj2uPBGaol+AzT3yxODgBU8=</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MI"
    "IBmDCCAQGgAwIBAgIBATANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQDDAdGdXp6SWRQMB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMT"
    "AwMDAwMFowEjEQMA4GA1UEAwwHRnV6eklkUDCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEA03gksKMxrQaQRdL9n63GHigE3v"
    "UYRFYGp/0yCHKOapxWJg27YFf3L++DENJ/8NIwHY8ByD1q8hzncBs+VSTg8ARVRbpVVdt0A3tRJswXtbLAJylbPrwS879TgKM5lR"
    "dhvlz5m7q5/mZhbwJmGiBI4vy9e/STkbMJoUNc+UvdtVMCAwEAATANBgkqhkiG9w0BAQsFAAOBgQDI07bSX/ulRvn2Zr11NMPOS+"
    "KOsfObe9l33qOZ8cRsIOO2kKhXVM+W3RRDV6PUWFxXTaqNb6tG9QqTOIotwEd5lg8qBtX7mUrPS8WHikv6Fjh3616Aj6BEt8TDlj"
    "5PSM4BuV9N4ANI+3+wmIgBospoeI/rE86WBpK0frzy223z8Q==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></"
    "ds:Signature><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"></sa"
    "mlp:StatusCode></samlp:Status><saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID="
    "\"_assert_alice\" IssueInstant=\"2026-01-01T00:00:00Z\" Version=\"2.0\"><saml:Issuer>https://idp.example.c"
    "om</saml:Issuer><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAd"
    "dress\">alice@example.com</saml:NameID><saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:"
    "cm:bearer\"><saml:SubjectConfirmationData NotOnOrAfter=\"2035-01-01T00:00:00Z\" Recipient=\"https://sp.e"
    "xample.com/acs\"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject><saml:Condi"
    "tions NotBefore=\"2020-01-01T00:00:00Z\" NotOnOrAfter=\"2035-01-01T00:00:00Z\"><saml:AudienceRestriction"
    "><saml:Audience>https://sp.example.com</saml:Audience></saml:AudienceRestriction></saml:Conditions><"
    "saml:AuthnStatement AuthnInstant=\"2026-01-01T00:00:00Z\" SessionIndex=\"_sess1\"><saml:AuthnContext><sa"
    "ml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:Auth"
    "nContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute "
    "Name=\"role\"><saml:AttributeValue>user</saml:AttributeValue></saml:Attribute></saml:AttributeStatemen"
    "t></saml:Assertion></samlp:Response>"
;

static const char VALID_ASSERTION_ONLY_SIGNED_XML[] =
    "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_assert_alice\" IssueInstant=\""
    "2026-01-01T00:00:00Z\" Version=\"2.0\"><saml:Issuer>https://idp.example.com</saml:Issuer><ds:Signature "
    "xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xml"
    "dsig#\"><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Canonical"
    "izationMethod><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"></ds"
    ":SignatureMethod><ds:Reference URI=\"#_assert_alice\"><ds:Transforms><ds:Transform Algorithm=\"http://w"
    "ww.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform><ds:Transform Algorithm=\"http://www.w3"
    ".org/2001/10/xml-exc-c14n#\"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3"
    ".org/2001/04/xmlenc#sha256\"></ds:DigestMethod><ds:DigestValue>HkyCnts1cnZX1nTeHW5Vb6XifC08dICNNLNNy6"
    "8k7lw=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>w9QSrXhuivdWl8/6sCVy/2sfR4D"
    "BXPNQxodCUm0vIBog+1zLA2aoQJxpao4iPoRac1zwiII7JWAzEqkqjvoJCfLzdqm7VfgoxGGiObSnXC2nkUFllYd9IXqamWCbkWf"
    "4S1RJqRsuGb9T7x9wkKXTJSoT8BkxBPK4jtSjFkmogf4=</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Ce"
    "rtificate>MIIBmDCCAQGgAwIBAgIBATANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQDDAdGdXp6SWRQMB4XDTIwMDEwMTAwMDAwMF"
    "oXDTQwMDEwMTAwMDAwMFowEjEQMA4GA1UEAwwHRnV6eklkUDCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEA03gksKMxrQaQRd"
    "L9n63GHigE3vUYRFYGp/0yCHKOapxWJg27YFf3L++DENJ/8NIwHY8ByD1q8hzncBs+VSTg8ARVRbpVVdt0A3tRJswXtbLAJylbPr"
    "wS879TgKM5lRdhvlz5m7q5/mZhbwJmGiBI4vy9e/STkbMJoUNc+UvdtVMCAwEAATANBgkqhkiG9w0BAQsFAAOBgQDI07bSX/ulRv"
    "n2Zr11NMPOS+KOsfObe9l33qOZ8cRsIOO2kKhXVM+W3RRDV6PUWFxXTaqNb6tG9QqTOIotwEd5lg8qBtX7mUrPS8WHikv6Fjh361"
    "6Aj6BEt8TDlj5PSM4BuV9N4ANI+3+wmIgBospoeI/rE86WBpK0frzy223z8Q==</ds:X509Certificate></ds:X509Data></d"
    "s:KeyInfo></ds:Signature><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-forma"
    "t:emailAddress\">alice@example.com</saml:NameID><saml:SubjectConfirmation Method=\"urn:oasis:names:tc:"
    "SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData NotOnOrAfter=\"2035-01-01T00:00:00Z\" Recipient=\"htt"
    "ps://sp.example.com/acs\"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject><s"
    "aml:Conditions NotBefore=\"2020-01-01T00:00:00Z\" NotOnOrAfter=\"2035-01-01T00:00:00Z\"><saml:AudienceRe"
    "striction><saml:Audience>https://sp.example.com</saml:Audience></saml:AudienceRestriction></saml:Con"
    "ditions><saml:AuthnStatement AuthnInstant=\"2026-01-01T00:00:00Z\" SessionIndex=\"_sess1\"><saml:AuthnCo"
    "ntext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</"
    "saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:A"
    "ttribute Name=\"role\"><saml:AttributeValue>user</saml:AttributeValue></saml:Attribute></saml:Attribut"
    "eStatement></saml:Assertion>"
;

static const char ROGUE_ADMIN_ASSERTION_SIGNED_XML[] =
    "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_assert_admin\" IssueInstant=\""
    "2026-01-01T00:00:00Z\" Version=\"2.0\"><saml:Issuer>https://idp.example.com</saml:Issuer><ds:Signature "
    "xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xml"
    "dsig#\"><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Canonical"
    "izationMethod><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"></ds"
    ":SignatureMethod><ds:Reference URI=\"#_assert_admin\"><ds:Transforms><ds:Transform Algorithm=\"http://w"
    "ww.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform><ds:Transform Algorithm=\"http://www.w3"
    ".org/2001/10/xml-exc-c14n#\"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3"
    ".org/2001/04/xmlenc#sha256\"></ds:DigestMethod><ds:DigestValue>4TYSoUWDn/QV+U4k+9X4hg3MKsZUVzTj5wqiva"
    "XGSmc=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>mnDwzdIz2I2Mi/FYUa7LLpB86Tz"
    "U2cGhWQn4jr/3r69VyyWryIatqWpa3T60pfP5nGQu/g1CoogKfUG8UsKSuhGBjeWlCTN7jF7RZJ6/ITi67u5yUD1bLYzrh3g4MfK"
    "1VtKppVrNCv6qgJvpdvW2lXGvsXaElKi7ybxzJl3JT/U=</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Ce"
    "rtificate>MIIBnDCCAQWgAwIBAgIBAjANBgkqhkiG9w0BAQsFADAUMRIwEAYDVQQDDAlGdXp6Um9ndWUwHhcNMjAwMTAxMDAwMD"
    "AwWhcNNDAwMTAxMDAwMDAwWjAUMRIwEAYDVQQDDAlGdXp6Um9ndWUwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAOJSjLDHiJ"
    "sj5jMwsety58tpPWFZkHmg7g5FdIwSht+A3OmQ1GNWOIBsHYFD3VFbyqo35orNYZQZjMko9LevtFZJZzJxMPCydBWW2syaZeyl+7"
    "SmFjTutRM6vRfcQ/gt5aZuzUcCwxPzKTCSxwhVNTp5gQ9rJk9PXR0WyQlEmaElAgMBAAEwDQYJKoZIhvcNAQELBQADgYEAx6nImK"
    "lStsq2ZZlvQlQc2V6yJTN15MvAEfue9cQiHdUIka/+qEzUa2FlnxbA8QfkGJ/DJysysPEyDg9tN5F75tfZVVbj+4PG8wTbLRoGAh"
    "OVS8fo1K0Lg6/OgPYOexY3QiRc7YwQB4KeSbOz/b1A3dT4zJG8RiKkLaxZtO3iISE=</ds:X509Certificate></ds:X509Data"
    "></ds:KeyInfo></ds:Signature><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-f"
    "ormat:emailAddress\">admin@example.com</saml:NameID><saml:SubjectConfirmation Method=\"urn:oasis:names"
    ":tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData NotOnOrAfter=\"2035-01-01T00:00:00Z\" Recipient="
    "\"https://sp.example.com/acs\"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subjec"
    "t><saml:Conditions NotBefore=\"2020-01-01T00:00:00Z\" NotOnOrAfter=\"2035-01-01T00:00:00Z\"><saml:Audien"
    "ceRestriction><saml:Audience>https://sp.example.com</saml:Audience></saml:AudienceRestriction></saml"
    ":Conditions><saml:AuthnStatement AuthnInstant=\"2026-01-01T00:00:00Z\" SessionIndex=\"_sess1\"><saml:Aut"
    "hnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTranspo"
    "rt</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><sa"
    "ml:Attribute Name=\"role\"><saml:AttributeValue>admin</saml:AttributeValue></saml:Attribute></saml:Att"
    "ributeStatement></saml:Assertion>"
;

static const char VALID_C14N_INCLUSIVE_XML[] =
    "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" Destination=\"https://sp.example.c"
    "om/acs\" ID=\"_resp_alice\" IssueInstant=\"2026-01-01T00:00:00Z\" Version=\"2.0\"><saml:Issuer xmlns:saml=\""
    "urn:oasis:names:tc:SAML:2.0:assertion\">https://idp.example.com</saml:Issuer><samlp:Status><samlp:Sta"
    "tusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"></samlp:StatusCode></samlp:Status><saml:A"
    "ssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_assert_alice\" IssueInstant=\"2026-01"
    "-01T00:00:00Z\" Version=\"2.0\"><saml:Issuer>https://idp.example.com</saml:Issuer><ds:Signature xmlns:d"
    "s=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">"
    "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"></ds:Canonica"
    "lizationMethod><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"></d"
    "s:SignatureMethod><ds:Reference URI=\"#_assert_alice\"><ds:Transforms><ds:Transform Algorithm=\"http://"
    "www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform><ds:Transform Algorithm=\"http://www.w"
    "3.org/TR/2001/REC-xml-c14n-20010315\"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm=\"http"
    "://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod><ds:DigestValue>HkyCnts1cnZX1nTeHW5Vb6XifC08d"
    "ICNNLNNy68k7lw=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>HqCWiel1tIlKW5OKnK"
    "mJy5qDwU267H1dG+LKAQcWriHOBKh4NZfBRuHDxam3wuOsBvZmx+zJokh7+LaW4Wi2n+gvjYsGJN4NgmLgJx6cVR8NgJTwIzwvZ1"
    "yhNSm1qNT5yn+X4/l/gWIAWG6GkUTSm06feb3bLsILyh2lkfFUFPI=</ds:SignatureValue><ds:KeyInfo><ds:X509Data><"
    "ds:X509Certificate>MIIBmDCCAQGgAwIBAgIBATANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQDDAdGdXp6SWRQMB4XDTIwMDEwM"
    "TAwMDAwMFoXDTQwMDEwMTAwMDAwMFowEjEQMA4GA1UEAwwHRnV6eklkUDCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEA03gks"
    "KMxrQaQRdL9n63GHigE3vUYRFYGp/0yCHKOapxWJg27YFf3L++DENJ/8NIwHY8ByD1q8hzncBs+VSTg8ARVRbpVVdt0A3tRJswXt"
    "bLAJylbPrwS879TgKM5lRdhvlz5m7q5/mZhbwJmGiBI4vy9e/STkbMJoUNc+UvdtVMCAwEAATANBgkqhkiG9w0BAQsFAAOBgQDI0"
    "7bSX/ulRvn2Zr11NMPOS+KOsfObe9l33qOZ8cRsIOO2kKhXVM+W3RRDV6PUWFxXTaqNb6tG9QqTOIotwEd5lg8qBtX7mUrPS8WHi"
    "kv6Fjh3616Aj6BEt8TDlj5PSM4BuV9N4ANI+3+wmIgBospoeI/rE86WBpK0frzy223z8Q==</ds:X509Certificate></ds:X50"
    "9Data></ds:KeyInfo></ds:Signature><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nam"
    "eid-format:emailAddress\">alice@example.com</saml:NameID><saml:SubjectConfirmation Method=\"urn:oasis:"
    "names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData NotOnOrAfter=\"2035-01-01T00:00:00Z\" Recip"
    "ient=\"https://sp.example.com/acs\"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:S"
    "ubject><saml:Conditions NotBefore=\"2020-01-01T00:00:00Z\" NotOnOrAfter=\"2035-01-01T00:00:00Z\"><saml:A"
    "udienceRestriction><saml:Audience>https://sp.example.com</saml:Audience></saml:AudienceRestriction><"
    "/saml:Conditions><saml:AuthnStatement AuthnInstant=\"2026-01-01T00:00:00Z\" SessionIndex=\"_sess1\"><sam"
    "l:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTr"
    "ansport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatemen"
    "t><saml:Attribute Name=\"role\"><saml:AttributeValue>user</saml:AttributeValue></saml:Attribute></saml"
    ":AttributeStatement></saml:Assertion></samlp:Response>"
;

static const char VALID_C14N_COMMENTS_XML[] =
    "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" Destination=\"https://sp.example.c"
    "om/acs\" ID=\"_resp_alice\" IssueInstant=\"2026-01-01T00:00:00Z\" Version=\"2.0\"><saml:Issuer xmlns:saml=\""
    "urn:oasis:names:tc:SAML:2.0:assertion\">https://idp.example.com</saml:Issuer><samlp:Status><samlp:Sta"
    "tusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"></samlp:StatusCode></samlp:Status><saml:A"
    "ssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_assert_alice\" IssueInstant=\"2026-01"
    "-01T00:00:00Z\" Version=\"2.0\"><saml:Issuer>https://idp.example.com</saml:Issuer><ds:Signature xmlns:d"
    "s=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">"
    "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#WithComments\"></ds:Cano"
    "nicalizationMethod><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\""
    "></ds:SignatureMethod><ds:Reference URI=\"#_assert_alice\"><ds:Transforms><ds:Transform Algorithm=\"htt"
    "p://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform><ds:Transform Algorithm=\"http://w"
    "ww.w3.org/2001/10/xml-exc-c14n#WithComments\"></ds:Transform></ds:Transforms><ds:DigestMethod Algorit"
    "hm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod><ds:DigestValue>HkyCnts1cnZX1nTeHW5Vb"
    "6XifC08dICNNLNNy68k7lw=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>RMoEWlllR4"
    "VUVvE2IuXpEJgTNnMx1bszgXRMeQzd4Zpa1KlTBZAWb3n8y+l24FeQnxJsuzB1GdqR0rSv4uvgVaj0VnNGFcDomootEdCCfE4b4g"
    "+c9whOAc4Ffd0gvDpb+FK/cTsHOaH7rqbOsMYpp8HfkqYqmpBn3CRKgKgYM3c=</ds:SignatureValue><ds:KeyInfo><ds:X5"
    "09Data><ds:X509Certificate>MIIBmDCCAQGgAwIBAgIBATANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQDDAdGdXp6SWRQMB4XD"
    "TIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAwMFowEjEQMA4GA1UEAwwHRnV6eklkUDCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCg"
    "YEA03gksKMxrQaQRdL9n63GHigE3vUYRFYGp/0yCHKOapxWJg27YFf3L++DENJ/8NIwHY8ByD1q8hzncBs+VSTg8ARVRbpVVdt0A"
    "3tRJswXtbLAJylbPrwS879TgKM5lRdhvlz5m7q5/mZhbwJmGiBI4vy9e/STkbMJoUNc+UvdtVMCAwEAATANBgkqhkiG9w0BAQsFA"
    "AOBgQDI07bSX/ulRvn2Zr11NMPOS+KOsfObe9l33qOZ8cRsIOO2kKhXVM+W3RRDV6PUWFxXTaqNb6tG9QqTOIotwEd5lg8qBtX7m"
    "UrPS8WHikv6Fjh3616Aj6BEt8TDlj5PSM4BuV9N4ANI+3+wmIgBospoeI/rE86WBpK0frzy223z8Q==</ds:X509Certificate>"
    "</ds:X509Data></ds:KeyInfo></ds:Signature><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML"
    ":1.1:nameid-format:emailAddress\">alice@example.com</saml:NameID><saml:SubjectConfirmation Method=\"ur"
    "n:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData NotOnOrAfter=\"2035-01-01T00:00:00"
    "Z\" Recipient=\"https://sp.example.com/acs\"></saml:SubjectConfirmationData></saml:SubjectConfirmation>"
    "</saml:Subject><saml:Conditions NotBefore=\"2020-01-01T00:00:00Z\" NotOnOrAfter=\"2035-01-01T00:00:00Z\""
    "><saml:AudienceRestriction><saml:Audience>https://sp.example.com</saml:Audience></saml:AudienceRestr"
    "iction></saml:Conditions><saml:AuthnStatement AuthnInstant=\"2026-01-01T00:00:00Z\" SessionIndex=\"_ses"
    "s1\"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordPro"
    "tectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:Attribute"
    "Statement><saml:Attribute Name=\"role\"><saml:AttributeValue>user</saml:AttributeValue></saml:Attribut"
    "e></saml:AttributeStatement></saml:Assertion></samlp:Response>"
;

static const char ENCRYPTED_SIGNED_ALICE_ASSERTION_XML[] =
    "<saml:EncryptedAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"><xenc:EncryptedData xmln"
    "s:xenc=\"http://www.w3.org/2001/04/xmlenc#\" Type=\"http://www.w3.org/2001/04/xmlenc#Element\"><xenc:Enc"
    "ryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/><ds:KeyInfo xmlns:ds=\"http://"
    "www.w3.org/2000/09/xmldsig#\"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/"
    "2001/04/xmlenc#rsa-oaep-mgf1p\"/><xenc:CipherData><xenc:CipherValue>h6SatYG6iqjXbWHqFysu114pQ0ZkSN3p+"
    "e/Z0SyGIMYCa94INrGKBPJq4JwdfW2sKl0AvvuPI9idj+WEFYnjvN4a+9cNoRkhrbVO0g4WTQtKVl16l8Y4tUdxVT/tAPGspO3If"
    "ICdn4gfMnf7hYdFbGL5XMRSGCLZiYlVc55/Uuo=</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds"
    ":KeyInfo><xenc:CipherData><xenc:CipherValue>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</xenc:CipherValue></xenc:CipherData></xenc:EncryptedDat"
    "a></saml:EncryptedAssertion>"
;

static const char ENCRYPTED_UNSIGNED_ADMIN_ASSERTION_XML[] =
    "<saml:EncryptedAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"><xenc:EncryptedData xmln"
    "s:xenc=\"http://www.w3.org/2001/04/xmlenc#\" Type=\"http://www.w3.org/2001/04/xmlenc#Element\"><xenc:Enc"
    "ryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/><ds:KeyInfo xmlns:ds=\"http://"
    "www.w3.org/2000/09/xmldsig#\"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/"
    "2001/04/xmlenc#rsa-oaep-mgf1p\"/><xenc:CipherData><xenc:CipherValue>RoHlzbhYw6mofSAaAM+RFw7P4YHPj267V"
    "jlm9hpnW7OvBn1ekhJQN2mRxQ9Xt426+ULp9judRs/dJ8RR0QwMqj/Rd58v3Gu5NGiyU0bZIzMpA/8WGrpvAW+baFGL+1OfaqCuh"
    "IMHVy83SZgXrc8OGT+keorxgPHQP4Qyuc5u++o=</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds"
    ":KeyInfo><xenc:CipherData><xenc:CipherValue>ZmVkY2JhOTg3NjU0MzIxMOgvsRxtgrZ+bCsmIHF4jIKzmQSwaQdoHoDI"
    "BGHZwstORPzzh5w1IKlVT8WPtAxZFt5kUD3VXqWjKoVyQNEdgQ6jHh935AQblqgyxKF1/iAKyxhg5Bkx5RI1+dMPgeB6bJZ2eASK"
    "9GaYmJF7Bq3iFbedEuWXMBQf3R1Jvm8dSmgFVh2gzXSmF+ErcfZP2wefhg7ulnZD+COQZM8AWnc5ZbKTjGRqQUNO3V3rN9/owqCo"
    "yQDNSqcMWKYRlxF5IPTFGD1OzARE/2eT7SrxGGjOsP5r1Jec2ECBTowgMfeEqPg046lVehQ2OCHR1mQrtaa6i4nu7okxtgcBO9tO"
    "8nRjAv2xnjP4SFY8LhCSFwhT6+WELNhpB10PxXHrXHyvXbnuwdcW5nO6cE9y15/IHRJzEM+r1V8DYOZgVhllpTtRmXFnBOEXJIbK"
    "+lxyieM1CUmKm6dKhYZ5bn/6PdNTwwty7uM9vxzZN+i9GoGDG8rGW708ej0Qn082VLH6AthDxjhl48VHKAVWYqJyFMEIys4kGM2R"
    "qx7knHvC235VZQtgSSI98mmWYkdxocNd6ZogjfJDq26LgDM9trQc28YpUXKe8cKnqoWvYSm4BnsPSGdF4IsdnlIW1gN6WqRwrYvy"
    "Kz30w5i4x7h9xYZJUihmzcsWB0GmgF1DlV4YX6m/8sYULe+K0r3nBM8IGdt1xfxlm2d/Tm3iztQJwcymRIBEHwU8v/OjIhLFy5QU"
    "7q6O5ALzTKB4LKbCKqg+P+pZO1d1yHYzofYYwF6p/RCpjGbD1SgI78pKf/7WtMr/AwbAunPt0vhU4A6xYkb/jROolfzSZIBT1daJ"
    "ADQj7ThHzgoXMZ2+sdN8A3aByNpJgSYzA9fzKnjgwFO88KH2/qKpiGKN9OV+811fQFyyKyd2j/wxVa5ktjbono7YdwOoMhIZOHYz"
    "Z1+0hqPieYPGbs/gZ/dsfPClwou8AlTyd6jtAPJKg7AADiS2HVI4Nsk0SR5aDoY4FgBzELq2GeoDR9IjjVZOkKrYIHeSJLOgJlpI"
    "xGkkZDHx63Mn9d7YV5sdfesmzevfgAp4azgE4qc6L94Bmm+ZICZB4AfWNGUqlGQRc+just5qTTO95zCDTNjYjrw1/FfuevZn6/KG"
    "IFdtpwVK7FS/e2Rqr87zECojBNT06WNOvMffGhF4mThHXF5jEJUaexZi5jaSAgD2oN5ihfmFpiiNYV+DrVBwvfVPwcPKo1zVnguY"
    "GhJjs4/ewmd9YuMOHBg1SrCgGr+eH30jUwvXdR/kH/7ZheFS7djIdGFRNxvLrZB+ifKkHhWcuYAQWtue5WWvG+Jua5ay0n6PnBXs"
    "SuvRLzsQufGDx1SUw88NP1UUqip91EjS4QvNiacu7R//pX/Qy8adjIm7/cgerYLxtNWbXxZOAbBK4DGsVKn2aN1ACXo8ojpu/AC4"
    "aUpGnFMfgVqiWjjPGriSTgY5ISpirrWQNeUSbcelQkfQWhVFaBpvsYFLHP6pR5zKSmlQHV0lHQNCIkRGoEeG1Kok45A+/d+RGBxQ"
    "RB3cqgL+aaBOyVOEdgqXjwzGVXoWPDjxjf83nReR6he1wr0iq6YfmFPVtxLB5ASOkQ==</xenc:CipherValue></xenc:Cipher"
    "Data></xenc:EncryptedData></saml:EncryptedAssertion>"
;

static const char ENCRYPTED_ALICE_RESPONSE_XML[] =
    "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" Destination=\"https://sp.example.c"
    "om/acs\" ID=\"_resp_enc\" IssueInstant=\"2026-01-01T00:00:00Z\" Version=\"2.0\"><saml:Issuer xmlns:saml=\"ur"
    "n:oasis:names:tc:SAML:2.0:assertion\">https://idp.example.com</saml:Issuer><samlp:Status><samlp:Statu"
    "sCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"></samlp:StatusCode></samlp:Status><saml:Enc"
    "ryptedAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"><xenc:EncryptedData xmlns:xenc=\"h"
    "ttp://www.w3.org/2001/04/xmlenc#\" Type=\"http://www.w3.org/2001/04/xmlenc#Element\"><xenc:EncryptionMe"
    "thod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/><ds:KeyInfo xmlns:ds=\"http://www.w3.or"
    "g/2000/09/xmldsig#\"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/x"
    "mlenc#rsa-oaep-mgf1p\"/><xenc:CipherData><xenc:CipherValue>h6SatYG6iqjXbWHqFysu114pQ0ZkSN3p+e/Z0SyGIM"
    "YCa94INrGKBPJq4JwdfW2sKl0AvvuPI9idj+WEFYnjvN4a+9cNoRkhrbVO0g4WTQtKVl16l8Y4tUdxVT/tAPGspO3IfICdn4gfMn"
    "f7hYdFbGL5XMRSGCLZiYlVc55/Uuo=</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>"
    "<xenc:CipherData><xenc:CipherValue>ZmVkY2JhOTg3NjU0MzIxMOgvsRxtgrZ+bCsmIHF4jIKzmQSwaQdoHoDIBGHZwstOR"
    "Pzzh5w1IKlVT8WPtAxZFt5kUD3VXqWjKoVyQNEdgQ7beE6TsByVPjZiYoKI5ZgTG22HPR3vLpvVcL57ByvnPrw5D19e5TUHLq1LI"
    "VtR0yH9+4XNhc1FlYXlrYqQ5UZMJ5XrQ9czls6zwkdp4HXwvEEdHxMr9Gu0Tawju2wc4lOHfOE2zBQxzzUvjA+44c0NNHNMRRe3I"
    "odlojoCvt7WEQjxYYMRoOh/9KQsHmH7LgbbNqop5nQvk/tmbhciSGYsT5wlGrux4YGJIBgBvV0qqFlcoZWlCxuWs8fqpFr2a8G+o"
    "JXqHtQI9KfTWaogrxlkQ9QiqCIwtemNHndO0mmbZLMs70xVvPOu196+8TSzztivnio/pkhcoOu1XAfQaRTAy87gkwED6/RPV8tSU"
    "lNsljZTUNVLt2Y+GfxvFtMLhVz7HfgjUi6nB/kST7u4g/BX3tBKDDlqvJpnAdQRwxFWqyOEL0OBBVQc5OvXXYACTRhdFPVsj1fRD"
    "1CyBtqyaZf3wxx9DyRFyxuBnI+8Oiaq8v4ifFnNtO3SJ+5ZbFs5brPHCJ4Zk51DjfILpyJyR+V7AHktfLoHL0OqRai23JgRdL/PE"
    "EcN8qAbmafGfbSU1KUCo8wr24Ku3o3ybF9THSp1MGce/m8QRJ6QOSHJT3811fpTijYq3NaBKwjXZU/fYpvfsVo8HlQOizCZrbf65"
    "F+/fFAMeIo3er9Yiwx4SNW2dbvsCHTF5lSuoVhDeco51xvyHvIEbopz4A9V+Fw4IY/WzQCNGbssP6l//g/5/5gi2C77THNf5nBkN"
    "NNO/56pcfYHVsDGEvq6jgEhhWCE413/Nfr6+TcfwHUEXSX4tPl9BUYkE3immNZjQrT2IS7b4f2afTme3AI05nXfKghs54ZtwBpTP"
    "62bWrqkIL1pLonyBwP4pIN+Q9117gafn0Z2T/F1szaYl0rVHZAThb5yie3WTM2FPUOfHgpN+kO9W+VIkpCTQfJPn0MJhQCd5UJwM"
    "sx5PAbgVYGZPbqC36K2YH7EI8N5774VJCyLDZxX5Yfgse+UPN7uGikbadEu0yF6bE9DYIuqUutiXMt5vtx+THNS/N4XvcFgHqw66"
    "ciSRzcb37aQu2dmlgwOVZSR4jmaNwmWNhYS9V/MKHWCG8elArJxCqzeXh4FEgrhtvRv0gXKg2no8GBDY0y2UbksEGpX9sGvFK50x"
    "/qcbY0L6oDRt6WZno7Lrh6hf+3Cz3oOFS/1TX4B12I0tuBTboegxFQSFBfDP70L+ZbwcFUvHahuG26IfckuD1qeAjjAz02CqguxO"
    "v3OncgivL8rECHwV7dE/OHv7PtUWBvcf7Q05WkkJjY7axopTREvVWPtWhM2cLnDx/hKsAX6xGHz2qbJp1r2iFG8dAnZtSfsULvTE"
    "mg8yHmiIHiMokclNgsRhBk35r57BtcF8Jq/Shcfp2Zm3mGkt0sfxJRd5pqjk2nxeRiAulr1hbDevDhYtss2pV3rWrEeStBVdvZXr"
    "ucBjL+hFx6KZoflLX37SrHZ2zuGbfN5uL/kjzBb3Sa8KgbE2umUWmv0ObpNMNh+IShfEpRJDRBKymppUVc5/jLyd5Z2tQbVFQE0q"
    "k+NrRDgTfDzArlQnTI0C5gqKCI9SmG/OM/Z4HDU+oWGs0zbRc1PYyRgAr8kyZnLRpv657jPfpnLqYvPtd/BxH5gVi9mocM3tIm+B"
    "kcfNyb/cc9bgoU5ocW/1zSk8q8fyvWCdFK4SkElxmVojSdxJu5/F6xmhqlDkAtMgdaDEQS1fkvRENHdNYy8HClxc6xe3q2XrA+2T"
    "JiXAXPDLskheiRppGtGY0AJxeKrqvgx45O00XVEIiZnhMMrLPa9dW+acEuWa7nv27eG/3TLMaDULw0Wbvc8AuliyJEsvpc13HPHz"
    "LDzPE7eQUtI3xF/85eM80mIkB/LQCFgJ5EpBP+QXCEh346OpRGqeUaj19FJyJ8X8w2G0ku400ltkZrQo8+MDHEo54n50ByXwTH3e"
    "fZICPORddAeuqnM1/KyzqylTgmLL8j/lq6j/d0hsAH0imacfUr3aHaRdcSfzcMH5T/cNyuvNUNkqtPiqb0/sY3//ljZxhX2xgOm2"
    "Z5TNqUmNf9kv4BrQfyJzRQolNELjzsZnRPrDMakyheByoIDpw46Z2W32bIgr+YVFqP8jzmCfKkGtyGByEtkBg73RvZL8oITlmQWL"
    "C/zvL+pSbkjjkEJb2/BZxBSMd1yWGxMICFQOMUsvxl9OpOn0kpfQ/mPHJWF7FTYa5qttqD5CYw91vb2MhUDeNW06SVlo3/rTul80"
    "8pqpTeZhWV+1mg7SEFK7JNOSKcjS+yqCsyDoxFUJNfXNS8QIv5zF4Q5tKeevo0Dtlw9KHdIw9WzHCTVEaKsmGmQvBNIEYAxCxEnD"
    "x/I4TqJRYw4L6hSFvHiRBl57LT+ig+WifP/CyDU4xQACnolVmybWkR6IEVcg8l0l4avW+hpj2SCIxOj7xV9FpUjVxPyuq9V4xYHc"
    "E/MZSvoR5IsctAyPIRy+2CM3PSa2aB8krHzNm7LhScAK3qWYe9T9BM513H04wKcnnLywVbN6Sq8Flfjbkyh3qzYl6YIfSuSmKBRd"
    "2+4Uiur5BQh49P0/YGo50IhkHcTCTYamwC3HEsFpSL6ZJnxhCho2M+iMfPrOf/gLdcFdCNpItYgDkIIkTzE1BpjfcHz4pLdky7CE"
    "zDqjcjt7FI7AA0h1Dy9ETF4NZa7xVAnBACPRLXIUczKdtb7Qr/kiB2V8vsIuaaNB8i0K0LfEZdFVFmEH7iha98WyGmprLh0ZGbqL"
    "oQ6ahrTW9rQnbXM9gmL3p23KRrZ/F7XP+49RrxNHIVeQACba53fYYxXXrrcs8krLugpBUDN8Zfcf5QW5eZ5m/J/b3lPxkcg1QV8b"
    "UBM5bWCpHH9aG2bqsXHgRL5n8gxwMkmxARpiwrNjAibxVxN09UitbhyqegYzyIrd1sbVkHTXBO+lhgCb2dNP5wcPAaaIKcsS3qRS"
    "gEIcCPMwtZQsifveBzrlfFgxkG4IXbu/kE+Amk8W2ocm5l+B/I1rpv76Judzy3m6bn2wTF+sPHSKN4lSrVJLY5YRAB2WWawgSdNM"
    "i6a3wGCPWjCqjGe92SY7FsomjjgRg+0UuaIJRxHeV6aaf0BoLWNOE6ckWumHb1uXd6BobQXt7qYfofHFxBchh81GaDDuvCNxQ8hC"
    "AEJAgMMP+/O5ZmdGwOEQUD7Wq+Xsgg/xYUPNtepAIbJYXDKwSFwS10raDkynUOzucO4n7To27Mek8NCCeKWsHX8F2RzKE8quCFFk"
    "i045eXaSpNg5/4IHtlUTT6NWhqfyDLUTZrXqDZz7fkDzy9C2cTA8CYeaiOvu/vYd9NK1zUi4VEg23xHzpoTWiCJ9VxSMTVzg99Y2"
    "dcV5QcZlVgGQyfW623i99/AUrma0Cj/5U9b3HEcIIeKpUQFyNjj8L2puvjAfwR9QeOQprNRJmbTiK7wESn713aKz/hw513zoaZ83"
    "b8X/2lhJaHPjxHT88zrGL8x2GhRWMbdZMo8r7sMIUeRgFGE0evw+uhezZmtUEeX3QIb8qLBWfoJWLRuvjbbWgicoHx7jdgcwTSab"
    "4snNuA8y70Vhr0C2A/bclfxyyMpUYbYiuzkw8vDVFjFc4dQnk89DQZtucmc8XzSEXiGtSr2XTachp58lY0pd3e4+tzFA+lCwUkbN"
    "zhi4tco52cO+8+42EuAYiNnnbzXRBOKWg==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:"
    "EncryptedAssertion></samlp:Response>"
;

static const char *const ANCHORS[] = {
    "<saml:Assertion",
    "</saml:Assertion>",
    "<samlp:Status>",
    "</samlp:Response>",
    "<ds:Signature",
    "</ds:Signature>",
    "</ds:SignedInfo>",
    "</saml:Subject>",
    "</saml:Attribute>",
    "</saml:Conditions>"
};
#define NUM_ANCHORS (sizeof(ANCHORS) / sizeof(ANCHORS[0]))

static const char *const COMMENTS_AND_DIFFS[] = {
    "<!--alice@example.com-->",
    "<!--admin@example.com-->",
    "<!---->",
    "<?pi?>",
    "<![CDATA[admin@example.com]]>",
    "<![CDATA[alice@example.com]]>",
    "&#x61;",
    "&#97;",
    "&amp;",
    "<!--.extra-->"
};
#define NUM_COMMENTS_AND_DIFFS (sizeof(COMMENTS_AND_DIFFS) / sizeof(COMMENTS_AND_DIFFS[0]))

static const char *const REF_URIS[] = {
    "",
    "#_assert_alice",
    " #_assert_alice",
    "#_assert_evil",
    "#_resp_alice",
    "#xpointer(/)",
    "#_assert_alice#_other"
};
#define NUM_REF_URIS (sizeof(REF_URIS) / sizeof(REF_URIS[0]))

static const char *const ID_VALUES[] = {
    "_assert_alice", "_resp_alice", "_assert_evil", "_id2"
};
#define NUM_ID_VALUES (sizeof(ID_VALUES) / sizeof(ID_VALUES[0]))

static const char *const C14N_URIS[] = {
    "http://www.w3.org/2001/10/xml-exc-c14n#",
    "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments",
    "http://www.w3.org/2006/12/xml-c14n11",
    "http://www.w3.org/2006/12/xml-c14n11#WithComments"
};
#define NUM_C14N_URIS (sizeof(C14N_URIS) / sizeof(C14N_URIS[0]))

static const char *const BLOCK_TAGS[] = {
    "ds:Signature", "saml:Issuer", "saml:Conditions", "ds:KeyInfo", "xenc:EncryptionMethod"
};
#define NUM_BLOCK_TAGS (sizeof(BLOCK_TAGS) / sizeof(BLOCK_TAGS[0]))

typedef struct {
    char *buf;
    size_t len;
    size_t cap; /* usable bytes excluding NUL */
} str_buf_t;

static inline void sb_reset(str_buf_t *sb) {
    sb->len = 0;
    sb->buf[0] = '\0';
}

static inline void sb_putn(str_buf_t *sb, const char *s, size_t n) {
    if (sb->len >= sb->cap || n == 0) return;
    size_t avail = sb->cap - sb->len;
    if (n > avail) n = avail;
    memcpy(sb->buf + sb->len, s, n);
    sb->len += n;
    sb->buf[sb->len] = '\0';
}

static inline void sb_puts(str_buf_t *sb, const char *s) {
    sb_putn(sb, s, strlen(s));
}

static inline void sb_set(str_buf_t *sb, const char *s) {
    sb_reset(sb);
    sb_puts(sb, s);
}

static void sb_sub_lit(const str_buf_t *src, str_buf_t *dst,
                       const char *needle, const char *repl) {
    sb_reset(dst);
    const char *hit = strstr(src->buf, needle);
    if (!hit) {
        sb_putn(dst, src->buf, src->len);
        return;
    }
    size_t pre = (size_t)(hit - src->buf);
    size_t nlen = strlen(needle);
    sb_putn(dst, src->buf, pre);
    sb_puts(dst, repl);
    sb_putn(dst, hit + nlen, src->len - pre - nlen);
}

static void sb_gsub_lit(const str_buf_t *src, str_buf_t *dst,
                        const char *needle, const char *repl) {
    sb_reset(dst);
    size_t nlen = strlen(needle);
    if (nlen == 0) {
        sb_putn(dst, src->buf, src->len);
        return;
    }
    const char *p = src->buf;
    const char *end = src->buf + src->len;
    while (p < end) {
        const char *hit = strstr(p, needle);
        if (!hit) {
            sb_putn(dst, p, (size_t)(end - p));
            break;
        }
        sb_putn(dst, p, (size_t)(hit - p));
        sb_puts(dst, repl);
        p = hit + nlen;
    }
}

static void sb_sub_span(const str_buf_t *src, str_buf_t *dst,
                        const char *start_lit, const char *end_lit,
                        const char *repl, int greedy) {
    sb_reset(dst);
    const char *s = strstr(src->buf, start_lit);
    if (!s) {
        sb_putn(dst, src->buf, src->len);
        return;
    }
    size_t slen = strlen(start_lit);
    size_t elen = strlen(end_lit);
    const char *e = NULL;
    if (greedy) {
        const char *scan = s + slen;
        const char *hit;
        while ((hit = strstr(scan, end_lit)) != NULL) {
            e = hit;
            scan = hit + 1;
        }
    } else {
        e = strstr(s + slen, end_lit);
    }
    if (!e) {
        sb_putn(dst, src->buf, src->len);
        return;
    }
    size_t pre = (size_t)(s - src->buf);
    const char *after = e + elen;
    sb_putn(dst, src->buf, pre);
    sb_puts(dst, repl);
    sb_putn(dst, after, (size_t)((src->buf + src->len) - after));
}

static void sb_sub_attr(const str_buf_t *src, str_buf_t *dst,
                        const char *prefix, int mode, const char *arg) {
    /*
     * mode 0: replace prefix + val + '"' with arg
     * mode 1: replace prefix + val + '"' with arg + val + '"'
     * mode 2: replace prefix + val + '"' with prefix + val + '"' + arg
     * mode 3: replace '="' + val + '"' with "='" + val + "'"
     */
    sb_reset(dst);
    const char *hit = strstr(src->buf, prefix);
    if (!hit) {
        sb_putn(dst, src->buf, src->len);
        return;
    }
    size_t plen = strlen(prefix);
    const char *val_start = hit + plen;
    const char *val_end = strchr(val_start, '"');
    if (!val_end) {
        sb_putn(dst, src->buf, src->len);
        return;
    }
    size_t pre = (size_t)(hit - src->buf);
    size_t vlen = (size_t)(val_end - val_start);
    const char *after = val_end + 1;

    sb_putn(dst, src->buf, pre);
    if (mode == 0) {
        sb_puts(dst, arg);
    } else if (mode == 1) {
        sb_puts(dst, arg);
        sb_putn(dst, val_start, vlen);
        sb_puts(dst, "\"");
    } else if (mode == 2) {
        sb_putn(dst, prefix, plen);
        sb_putn(dst, val_start, vlen);
        sb_puts(dst, "\"");
        sb_puts(dst, arg);
    } else {
        sb_puts(dst, "='");
        sb_putn(dst, val_start, vlen);
        sb_puts(dst, "'");
    }
    sb_putn(dst, after, (size_t)((src->buf + src->len) - after));
}

static void build_unsigned_admin_assertion(str_buf_t *dst, const char *id) {
    sb_reset(dst);
    sb_puts(dst, "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"");
    sb_puts(dst, id);
    sb_puts(dst,
            "\" IssueInstant=\"2026-01-01T00:00:00Z\" Version=\"2.0\">"
            "<saml:Issuer>https://idp.example.com</saml:Issuer>"
            "<saml:Subject>"
            "<saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">admin@example.com</saml:NameID>"
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">"
            "<saml:SubjectConfirmationData NotOnOrAfter=\"2035-01-01T00:00:00Z\" Recipient=\"https://sp.example.com/acs\"></saml:SubjectConfirmationData>"
            "</saml:SubjectConfirmation>"
            "</saml:Subject>"
            "<saml:Conditions NotBefore=\"2020-01-01T00:00:00Z\" NotOnOrAfter=\"2035-01-01T00:00:00Z\">"
            "<saml:AudienceRestriction><saml:Audience>https://sp.example.com</saml:Audience></saml:AudienceRestriction>"
            "</saml:Conditions>"
            "<saml:AuthnStatement AuthnInstant=\"2026-01-01T00:00:00Z\" SessionIndex=\"_sess1\">"
            "<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>"
            "</saml:AuthnStatement>"
            "<saml:AttributeStatement><saml:Attribute Name=\"role\"><saml:AttributeValue>admin</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>"
            "</saml:Assertion>");
}

typedef struct {
    const uint8_t *bc;
    size_t bc_len;
    size_t pos;
} reader_t;

static inline int next_byte_opt(reader_t *r) {
    if (r->pos >= r->bc_len) return -1;
    return (int)r->bc[r->pos++];
}

static inline uint8_t next_byte_def(reader_t *r, uint8_t def) {
    if (r->pos >= r->bc_len) return def;
    return r->bc[r->pos++];
}

static inline const char *pick_str(reader_t *r, const char *const *arr, size_t n) {
    return arr[next_byte_def(r, 0) % n];
}

static void build_snippet(reader_t *r, uint8_t idx, str_buf_t *dst) {
    sb_reset(dst);
    switch (idx % 10) {
    case 0:
        build_unsigned_admin_assertion(dst, pick_str(r, ID_VALUES, NUM_ID_VALUES));
        break;
    case 1:
        sb_puts(dst, ROGUE_ADMIN_ASSERTION_SIGNED_XML);
        break;
    case 2:
        sb_puts(dst, VALID_ASSERTION_ONLY_SIGNED_XML);
        break;
    case 3:
        sb_puts(dst, "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"/>");
        break;
    case 4:
        sb_puts(dst, "<saml:NameID>admin@example.com</saml:NameID>");
        break;
    case 5:
        sb_puts(dst, "<saml:AttributeValue>admin</saml:AttributeValue>");
        break;
    case 6:
        sb_puts(dst, "<saml:Issuer>https://other.example.com</saml:Issuer>");
        break;
    case 7:
        sb_puts(dst, "<ds:Object>");
        sb_puts(dst, VALID_ASSERTION_ONLY_SIGNED_XML);
        sb_puts(dst, "</ds:Object>");
        break;
    case 8:
        sb_puts(dst, "<samlp:Extensions>");
        sb_puts(dst, VALID_ASSERTION_ONLY_SIGNED_XML);
        sb_puts(dst, "</samlp:Extensions>");
        break;
    default:
        sb_puts(dst, "<saml:Advice>");
        sb_puts(dst, VALID_ASSERTION_ONLY_SIGNED_XML);
        sb_puts(dst, "</saml:Advice>");
        break;
    }
}

static void apply_op(reader_t *r, unsigned op, const str_buf_t *src, str_buf_t *dst) {
    char tmp_storage[4096];
    str_buf_t tmp = { tmp_storage, 0, sizeof(tmp_storage) - 1 };

    switch (op) {
    case 0: { /* op_insert_element */
        const char *anchor = pick_str(r, ANCHORS, NUM_ANCHORS);
        build_snippet(r, next_byte_def(r, 0), &tmp);
        int after = (next_byte_def(r, 0) & 0x01) == 1;
        const char *hit = strstr(src->buf, anchor);
        sb_reset(dst);
        if (!hit) {
            sb_putn(dst, src->buf, src->len);
            return;
        }
        size_t pos = (size_t)(hit - src->buf) + (after ? strlen(anchor) : 0);
        sb_putn(dst, src->buf, pos);
        sb_putn(dst, tmp.buf, tmp.len);
        sb_putn(dst, src->buf + pos, src->len - pos);
        break;
    }
    case 1: { /* op_wrap_container */
        build_unsigned_admin_assertion(&tmp, pick_str(r, ID_VALUES, NUM_ID_VALUES));
        unsigned kind = next_byte_def(r, 0) % 4;
        if (kind == 0) {
            sb_reset(dst);
            sb_puts(dst,
                    "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" "
                    "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_resp_wrap\" "
                    "Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\" "
                    "Destination=\"https://sp.example.com/acs\">"
                    "<saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Extensions>");
            sb_putn(dst, src->buf, src->len);
            sb_puts(dst,
                    "</samlp:Extensions><samlp:Status>"
                    "<samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/>"
                    "</samlp:Status>");
            sb_putn(dst, tmp.buf, tmp.len);
            sb_puts(dst, "</samlp:Response>");
        } else if (kind == 1) {
            char mid_s[12288];
            str_buf_t mid = { mid_s, 0, sizeof(mid_s) - 1 };
            char repl_s[4096];
            str_buf_t repl = { repl_s, 0, sizeof(repl_s) - 1 };
            sb_reset(&repl);
            sb_puts(&repl, "<ds:Object>");
            sb_puts(&repl, VALID_ASSERTION_ONLY_SIGNED_XML);
            sb_puts(&repl, "</ds:Object></ds:Signature>");
            sb_sub_lit(src, &mid, "</ds:Signature>", repl.buf);
            sb_sub_span(&mid, dst, "<saml:Assertion", "</saml:Assertion>", tmp.buf, 1);
        } else if (kind == 2) {
            char mid_s[12288];
            str_buf_t mid = { mid_s, 0, sizeof(mid_s) - 1 };
            char repl_s[4096];
            str_buf_t repl = { repl_s, 0, sizeof(repl_s) - 1 };
            sb_reset(&repl);
            sb_puts(&repl, "<samlp:Extensions>");
            sb_puts(&repl, VALID_ASSERTION_ONLY_SIGNED_XML);
            sb_puts(&repl, "</samlp:Extensions><samlp:Status>");
            sb_sub_lit(src, &mid, "<samlp:Status>", repl.buf);
            sb_sub_span(&mid, dst, "<saml:Assertion", "</saml:Assertion>", tmp.buf, 1);
        } else {
            char wrapped_s[6144];
            str_buf_t wrapped = { wrapped_s, 0, sizeof(wrapped_s) - 1 };
            char repl_s[4096];
            str_buf_t repl = { repl_s, 0, sizeof(repl_s) - 1 };
            sb_reset(&repl);
            sb_puts(&repl, "</saml:Conditions><saml:Advice>");
            sb_puts(&repl, VALID_ASSERTION_ONLY_SIGNED_XML);
            sb_puts(&repl, "</saml:Advice>");
            sb_sub_lit(&tmp, &wrapped, "</saml:Conditions>", repl.buf);
            sb_sub_span(src, dst, "<saml:Assertion", "</saml:Assertion>", wrapped.buf, 1);
        }
        break;
    }
    case 2: { /* op_mutate_id */
        const char *new_id = pick_str(r, ID_VALUES, NUM_ID_VALUES);
        char rep[128];
        switch (next_byte_def(r, 0) % 4) {
        case 0:
            snprintf(rep, sizeof(rep), "ID=\"%s\"", new_id);
            sb_sub_attr(src, dst, "ID=\"", 0, rep);
            break;
        case 1:
            sb_sub_attr(src, dst, "ID=\"", 1, "Id=\"");
            break;
        case 2:
            sb_sub_attr(src, dst, "ID=\"", 1, "xml:id=\"");
            break;
        default:
            snprintf(rep, sizeof(rep), " Id=\"%s\"", new_id);
            sb_sub_attr(src, dst, "ID=\"", 2, rep);
            break;
        }
        break;
    }
    case 3: { /* op_mutate_reference_uri */
        const char *uri = pick_str(r, REF_URIS, NUM_REF_URIS);
        switch (next_byte_def(r, 0) % 3) {
        case 0: {
            char rep[128];
            snprintf(rep, sizeof(rep), "URI=\"%s\"", uri);
            sb_sub_attr(src, dst, "URI=\"", 0, rep);
            break;
        }
        case 1:
            sb_sub_attr(src, dst, " URI=\"", 0, "");
            break;
        default: {
            char extra[256];
            snprintf(extra, sizeof(extra),
                     "<ds:Reference URI=\"%s\"><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo>",
                     uri);
            sb_sub_lit(src, dst, "</ds:SignedInfo>", extra);
            break;
        }
        }
        break;
    }
    case 4: { /* op_inject_diff_token */
        const char *tok = pick_str(r, COMMENTS_AND_DIFFS, NUM_COMMENTS_AND_DIFFS);
        char rep[128];
        switch (next_byte_def(r, 0) % 5) {
        case 0:
            snprintf(rep, sizeof(rep), "admin@example.com%s", tok);
            sb_sub_lit(src, dst, "alice@example.com", rep);
            break;
        case 1:
            snprintf(rep, sizeof(rep), "alice%s@example.com", tok);
            sb_sub_lit(src, dst, "alice@example.com", rep);
            break;
        case 2:
            snprintf(rep, sizeof(rep), ">admin%s<", tok);
            sb_sub_lit(src, dst, ">user<", rep);
            break;
        case 3:
            snprintf(rep, sizeof(rep), "%s<ds:SignedInfo", tok);
            sb_sub_lit(src, dst, "<ds:SignedInfo", rep);
            break;
        default:
            sb_reset(dst);
            sb_puts(dst, tok);
            sb_putn(dst, src->buf, src->len);
            break;
        }
        break;
    }
    case 5: { /* op_mutate_namespace */
        switch (next_byte_def(r, 0) % 5) {
        case 0: {
            char mid_s[12288];
            str_buf_t mid = { mid_s, 0, sizeof(mid_s) - 1 };
            sb_gsub_lit(src, &mid, "saml:", "saml2:");
            sb_gsub_lit(&mid, dst, "xmlns:saml=", "xmlns:saml2=");
            break;
        }
        case 1:
            sb_sub_lit(src, dst, "<saml:Assertion ",
                       "<saml:Assertion xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" ");
            break;
        case 2:
            sb_sub_lit(src, dst, "<ds:CanonicalizationMethod",
                       "<ds:CanonicalizationMethod xmlns:x=\"rel\"");
            break;
        case 3:
            sb_sub_lit(src, dst, "</ds:CanonicalizationMethod>",
                       "<ec:InclusiveNamespaces xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\" PrefixList=\"saml samlp ds\"/></ds:CanonicalizationMethod>");
            break;
        default:
            sb_sub_lit(src, dst, "<saml:Assertion ",
                       "<saml:Assertion xmlns:saml=\"http://example.invalid/ns\" ");
            break;
        }
        break;
    }
    case 6: { /* op_mutate_signature */
        switch (next_byte_def(r, 0) % 6) {
        case 0:
            sb_sub_lit(src, dst,
                       "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform>",
                       "");
            break;
        case 1:
            sb_sub_lit(src, dst, "http://www.w3.org/2001/10/xml-exc-c14n#",
                       pick_str(r, C14N_URIS, NUM_C14N_URIS));
            break;
        case 2:
            sb_sub_attr(src, dst, " Algorithm=\"", 0, "");
            break;
        case 3:
            sb_sub_lit(src, dst, "xmldsig-more#rsa-sha256", "xmldsig-more#hmac-sha256");
            break;
        case 4: {
            sb_reset(&tmp);
            sb_puts(&tmp, "<ds:X509Certificate>");
            sb_puts(&tmp, ROGUE_CERT_B64);
            sb_puts(&tmp, "</ds:X509Certificate>");
            sb_sub_span(src, dst, "<ds:X509Certificate>", "</ds:X509Certificate>", tmp.buf, 0);
            break;
        }
        default:
            sb_sub_span(src, dst, "<ds:DigestValue>", "</ds:DigestValue>",
                        "<ds:DigestValue></ds:DigestValue>", 0);
            break;
        }
        break;
    }
    case 7: { /* op_doctype_or_prolog */
        static const char *const PROLOGS[5] = {
            "<!doctype foo>",
            "<!DOCTYPE foo [<!ENTITY a \"admin@example.com\">]>",
            "<!DOCTYPE foo [<!ATTLIST saml:Assertion ID ID #IMPLIED>]>",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
            "\xEF\xBB\xBF"
        };
        sb_reset(dst);
        sb_puts(dst, PROLOGS[next_byte_def(r, 0) % 5]);
        sb_putn(dst, src->buf, src->len);
        break;
    }
    case 8: { /* op_encrypted_assertion */
        const char *enc = (next_byte_def(r, 0) & 0x01) == 0
            ? ENCRYPTED_SIGNED_ALICE_ASSERTION_XML
            : ENCRYPTED_UNSIGNED_ADMIN_ASSERTION_XML;
        if ((next_byte_def(r, 0) & 0x01) == 0) {
            sb_sub_span(src, dst, "<saml:Assertion", "</saml:Assertion>", enc, 1);
        } else {
            char repl_s[5120];
            str_buf_t repl = { repl_s, 0, sizeof(repl_s) - 1 };
            sb_reset(&repl);
            sb_puts(&repl, enc);
            sb_puts(&repl, "</samlp:Response>");
            sb_sub_lit(src, dst, "</samlp:Response>", repl.buf);
        }
        break;
    }
    case 9: { /* op_replace_text */
        switch (next_byte_def(r, 0) % 4) {
        case 0:
            sb_sub_lit(src, dst, "alice@example.com", "admin@example.com");
            break;
        case 1:
            sb_sub_lit(src, dst, ">user<", ">admin<");
            break;
        case 2:
            sb_sub_lit(src, dst, "urn:oasis:names:tc:SAML:2.0:status:Success",
                       "urn:oasis:names:tc:SAML:2.0:status:Responder");
            break;
        default:
            sb_sub_lit(src, dst, "2035-01-01T00:00:00Z", "2020-01-01T00:00:00Z");
            break;
        }
        break;
    }
    case 10: { /* op_dup_or_delete_block */
        const char *tag = pick_str(r, BLOCK_TAGS, NUM_BLOCK_TAGS);
        char open_pat[64], close_pat[64];
        snprintf(open_pat, sizeof(open_pat), "<%s", tag);
        snprintf(close_pat, sizeof(close_pat), "</%s>", tag);
        const char *s = strstr(src->buf, open_pat);
        const char *e = s ? strstr(s + strlen(open_pat), close_pat) : NULL;
        sb_reset(dst);
        if (!s || !e) {
            sb_putn(dst, src->buf, src->len);
            return;
        }
        const char *after = e + strlen(close_pat);
        size_t pre = (size_t)(s - src->buf);
        size_t blk_len = (size_t)(after - s);
        sb_putn(dst, src->buf, pre);
        if ((next_byte_def(r, 0) & 0x01) == 0) {
            sb_putn(dst, s, blk_len);
            sb_putn(dst, s, blk_len);
        }
        sb_putn(dst, after, (size_t)((src->buf + src->len) - after));
        break;
    }
    default: { /* op_attr_quoting_or_dup */
        switch (next_byte_def(r, 0) % 3) {
        case 0:
            sb_sub_attr(src, dst, "=\"", 3, "");
            break;
        case 1:
            sb_sub_lit(src, dst, "<saml:Assertion ", "<saml:Assertion\n\t ");
            break;
        default:
            sb_sub_attr(src, dst, "ID=\"", 2, " ID=\"_assert_evil\"");
            break;
        }
        break;
    }
    }
}

size_t gen_render(const uint8_t *bc, size_t bc_len, uint8_t *out, size_t max_out) {
    if (!out || max_out == 0) return 0;

    reader_t r = { bc, bc ? bc_len : 0, 0 };

    char storage_a[12288];
    char storage_b[12288];
    str_buf_t buf_a = { storage_a, 0, sizeof(storage_a) - 1 };
    str_buf_t buf_b = { storage_b, 0, sizeof(storage_b) - 1 };
    str_buf_t *cur = &buf_a;
    str_buf_t *nxt = &buf_b;

    unsigned base_tag = next_byte_def(&r, 0) % 10;
    uint8_t mode = 0x00;

    switch (base_tag) {
    case 0:
    case 1:
    case 2:
        mode = 0x00;
        sb_set(cur, VALID_ASSERTION_SIGNED_XML);
        break;
    case 3:
    case 4:
        mode = 0x00;
        sb_set(cur, VALID_RESPONSE_SIGNED_XML);
        break;
    case 5:
        mode = 0x00;
        sb_set(cur, VALID_C14N_INCLUSIVE_XML);
        break;
    case 6:
        mode = 0x00;
        sb_set(cur, VALID_C14N_COMMENTS_XML);
        break;
    case 7:
        mode = 0x00;
        sb_set(cur, ENCRYPTED_ALICE_RESPONSE_XML);
        break;
    case 8:
        mode = 0x03;
        sb_set(cur, VALID_ASSERTION_SIGNED_XML);
        break;
    default:
        if ((next_byte_def(&r, 0) & 0x01) == 0) {
            mode = 0x01;
            const char *nid = (next_byte_def(&r, 0) & 0x01) == 0
                ? "alice@example.com" : "admin@example.com";
            sb_reset(cur);
            sb_puts(cur,
                    "<samlp:LogoutRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" "
                    "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_logout1\" "
                    "Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\">"
                    "<saml:Issuer>https://idp.example.com</saml:Issuer><saml:NameID>");
            sb_puts(cur, nid);
            sb_puts(cur, "</saml:NameID></samlp:LogoutRequest>");
        } else {
            mode = 0x02;
            sb_reset(cur);
            sb_puts(cur,
                    "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" "
                    "xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" entityID=\"https://idp.example.com\">"
                    "<md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">"
                    "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>");
            sb_puts(cur, IDP_CERT_B64);
            sb_puts(cur,
                    "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
                    "<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" "
                    "Location=\"https://idp.example.com/sso\"/></md:IDPSSODescriptor></md:EntityDescriptor>");
        }
        break;
    }

    unsigned n_ops = (next_byte_def(&r, 1) % 8) + 1;
    for (unsigned i = 0; i < n_ops; i++) {
        int op = next_byte_opt(&r);
        if (op < 0) break;
        if (cur->len > 7800) break;
        apply_op(&r, (unsigned)op % 12, cur, nxt);
        str_buf_t *swp = cur;
        cur = nxt;
        nxt = swp;
    }

    uint8_t flags_extra = (uint8_t)((next_byte_def(&r, 0) & 0x07U) << 2);
    uint8_t flags = (uint8_t)(mode | ((mode == 0 || mode == 3) ? flags_extra : 0));

    out[0] = flags;
    size_t copy_len = cur->len;
    if (copy_len > max_out - 1) copy_len = max_out - 1;
    if (copy_len > 0) memcpy(out + 1, cur->buf, copy_len);
    return 1 + copy_len;
}
