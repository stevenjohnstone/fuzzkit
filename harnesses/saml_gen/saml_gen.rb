# frozen_string_literal: true

# Compositional BytecodeVM SAML XML Mutator (`campaigns/saml_hybrid.rb`).
#
# Starts from a legitimately IdP-signed benign SAML Response (`alice@example.com`,
# `role=user`) and applies 1..8 chained structural XML/XMLDSig mutations driven
# by the input bytecode stream:
#   - Element insertion/wrapping (XSW patterns, Extensions, Advice, ds:Object)
#   - ID & Reference URI mutations
#   - Comment / PI / CDATA / entity / DOCTYPE parser-differential probes
#   - Namespace prefix & InclusiveNamespaces mutations
#   - Signature / Transform / C14N / Algorithm mutations
#   - EncryptedAssertion wrapping
#   - Attribute quoting & duplicate attribute probes

begin
  require "test_keys"
rescue LoadError
  require_relative "../saml/test_keys"
end

module SamlGen
  ANCHORS = [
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
  ].freeze

  COMMENTS_AND_DIFFS = [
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
  ].freeze

  REF_URIS = [
    "",
    "#_assert_alice",
    " #_assert_alice",
    "#_assert_evil",
    "#_resp_alice",
    "#xpointer(/)",
    "#_assert_alice#_other"
  ].freeze

  ID_VALUES = %w[_assert_alice _resp_alice _assert_evil _id2].freeze

  C14N_URIS = [
    "http://www.w3.org/2001/10/xml-exc-c14n#",
    "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments",
    "http://www.w3.org/2006/12/xml-c14n11",
    "http://www.w3.org/2006/12/xml-c14n11#WithComments"
  ].freeze

  class VM
    MAX_XML_BYTES = 7800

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
      arr[(next_byte || 0) % arr.size]
    end

    def build
      base_tag = (next_byte || 0) % 10
      mode, xml = select_base(base_tag)

      n_ops = ((next_byte || 1) % 8) + 1
      n_ops.times do
        op = next_byte
        break unless op
        break if xml.bytesize > MAX_XML_BYTES

        xml = apply_op(op % 12, xml)
      end

      flags_extra = ((next_byte || 0) & 0x07) << 2
      flags = mode | (mode == 0 || mode == 3 ? flags_extra : 0)
      [flags].pack("C") + xml.b
    end

    private

    def select_base(tag)
      case tag
      when 0, 1, 2
        [0x00, SamlFuzzKeys.valid_assertion_signed_xml.dup]
      when 3, 4
        [0x00, SamlFuzzKeys.valid_response_signed_xml.dup]
      when 5
        [0x00, SamlFuzzKeys.valid_c14n_inclusive_xml.dup]
      when 6
        [0x00, SamlFuzzKeys.valid_c14n_comments_xml.dup]
      when 7
        [0x00, SamlFuzzKeys.encrypted_alice_response_xml.dup]
      when 8
        [0x03, SamlFuzzKeys.valid_assertion_signed_xml.dup]
      else
        if ((next_byte || 0) & 0x01) == 0
          [0x01, build_logout_base]
        else
          [0x02, build_metadata_base]
        end
      end
    end

    def build_logout_base
      nid = ((next_byte || 0) & 0x01) == 0 ? SamlFuzzKeys::BENIGN_USER : SamlFuzzKeys::ATTACKER_USER
      "<samlp:LogoutRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_logout1\" Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\"><saml:Issuer>#{SamlFuzzKeys::IDP_ENTITY_ID}</saml:Issuer><saml:NameID>#{nid}</saml:NameID></samlp:LogoutRequest>"
    end

    def build_metadata_base
      "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" entityID=\"#{SamlFuzzKeys::IDP_ENTITY_ID}\"><md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"><md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>#{SamlFuzzKeys.idp_cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"https://idp.example.com/sso\"/></md:IDPSSODescriptor></md:EntityDescriptor>"
    end

    def snippet_for(idx)
      case idx % 10
      when 0 then SamlFuzzKeys.unsigned_admin_assertion_xml(id: pick(ID_VALUES))
      when 1 then SamlFuzzKeys.rogue_admin_assertion_signed_xml
      when 2 then SamlFuzzKeys.valid_assertion_only_signed_xml
      when 3 then '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/>'
      when 4 then "<saml:NameID>#{SamlFuzzKeys::ATTACKER_USER}</saml:NameID>"
      when 5 then "<saml:AttributeValue>#{SamlFuzzKeys::ATTACKER_ROLE}</saml:AttributeValue>"
      when 6 then "<saml:Issuer>https://other.example.com</saml:Issuer>"
      when 7 then "<ds:Object>#{SamlFuzzKeys.valid_assertion_only_signed_xml}</ds:Object>"
      when 8 then "<samlp:Extensions>#{SamlFuzzKeys.valid_assertion_only_signed_xml}</samlp:Extensions>"
      else "<saml:Advice>#{SamlFuzzKeys.valid_assertion_only_signed_xml}</saml:Advice>"
      end
    end

    def apply_op(op, xml)
      case op
      when 0 then op_insert_element(xml)
      when 1 then op_wrap_container(xml)
      when 2 then op_mutate_id(xml)
      when 3 then op_mutate_reference_uri(xml)
      when 4 then op_inject_diff_token(xml)
      when 5 then op_mutate_namespace(xml)
      when 6 then op_mutate_signature(xml)
      when 7 then op_doctype_or_prolog(xml)
      when 8 then op_encrypted_assertion(xml)
      when 9 then op_replace_text(xml)
      when 10 then op_dup_or_delete_block(xml)
      else op_attr_quoting_or_dup(xml)
      end
    end

    def op_insert_element(xml)
      anchor = pick(ANCHORS)
      snippet = snippet_for(next_byte || 0)
      after = ((next_byte || 0) & 0x01) == 1
      idx = xml.index(anchor)
      return xml unless idx

      pos = after ? idx + anchor.bytesize : idx
      xml[0, pos] + snippet + xml[pos..]
    end

    def op_wrap_container(xml)
      alt = SamlFuzzKeys.unsigned_admin_assertion_xml(id: pick(ID_VALUES))
      signed_a = SamlFuzzKeys.valid_assertion_only_signed_xml
      case (next_byte || 0) % 4
      when 0
        "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_resp_wrap\" Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\" Destination=\"#{SamlFuzzKeys::ACS_URL}\"><saml:Issuer>#{SamlFuzzKeys::IDP_ENTITY_ID}</saml:Issuer><samlp:Extensions>#{xml}</samlp:Extensions><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>#{alt}</samlp:Response>"
      when 1
        xml.sub("</ds:Signature>", "<ds:Object>#{signed_a}</ds:Object></ds:Signature>")
           .sub(%r{<saml:Assertion.*</saml:Assertion>}m, alt)
      when 2
        xml.sub("<samlp:Status>", "<samlp:Extensions>#{signed_a}</samlp:Extensions><samlp:Status>")
           .sub(%r{<saml:Assertion.*</saml:Assertion>}m, alt)
      else
        wrapped = alt.sub("</saml:Conditions>", "</saml:Conditions><saml:Advice>#{signed_a}</saml:Advice>")
        xml.sub(%r{<saml:Assertion.*</saml:Assertion>}m, wrapped)
      end
    end

    def op_mutate_id(xml)
      new_id = pick(ID_VALUES)
      case (next_byte || 0) % 4
      when 0 then xml.sub(/ID="[^"]*"/, "ID=\"#{new_id}\"")
      when 1 then xml.sub(/ID="([^"]*)"/, 'Id="\1"')
      when 2 then xml.sub(/ID="([^"]*)"/, 'xml:id="\1"')
      else xml.sub(/ID="([^"]*)"/, "ID=\"\\1\" Id=\"#{new_id}\"")
      end
    end

    def op_mutate_reference_uri(xml)
      uri = pick(REF_URIS)
      case (next_byte || 0) % 3
      when 0
        xml.sub(/URI="[^"]*"/, "URI=\"#{uri}\"")
      when 1
        xml.sub(/ URI="[^"]*"/, "")
      else
        extra_ref = "<ds:Reference URI=\"#{uri}\"><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>"
        xml.sub("</ds:SignedInfo>", "#{extra_ref}</ds:SignedInfo>")
      end
    end

    def op_inject_diff_token(xml)
      tok = pick(COMMENTS_AND_DIFFS)
      case (next_byte || 0) % 5
      when 0 then xml.sub("alice@example.com", "admin@example.com#{tok}")
      when 1 then xml.sub("alice@example.com", "alice#{tok}@example.com")
      when 2 then xml.sub(">user<", ">admin#{tok}<")
      when 3 then xml.sub("<ds:SignedInfo", "#{tok}<ds:SignedInfo")
      else "#{tok}#{xml}"
      end
    end

    def op_mutate_namespace(xml)
      case (next_byte || 0) % 5
      when 0
        xml.gsub("saml:", "saml2:").gsub("xmlns:saml=", "xmlns:saml2=")
      when 1
        xml.sub("<saml:Assertion ", '<saml:Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ')
      when 2
        xml.sub("<ds:CanonicalizationMethod", '<ds:CanonicalizationMethod xmlns:x="rel"')
      when 3
        inc = '<ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="saml samlp ds"/>'
        xml.sub("</ds:CanonicalizationMethod>", "#{inc}</ds:CanonicalizationMethod>")
      else
        xml.sub("<saml:Assertion ", '<saml:Assertion xmlns:saml="http://example.invalid/ns" ')
      end
    end

    def op_mutate_signature(xml)
      case (next_byte || 0) % 6
      when 0
        xml.sub(%r{<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"\s*/?>(?:</ds:Transform>)?}, "")
      when 1
        c14n = pick(C14N_URIS)
        xml.sub(%r{http://www\.w3\.org/2001/10/xml-exc-c14n#}, c14n)
      when 2
        xml.sub(/ Algorithm="[^"]*"/, "")
      when 3
        xml.sub("xmldsig-more#rsa-sha256", "xmldsig-more#hmac-sha256")
      when 4
        xml.sub(%r{<ds:X509Certificate>[^<]*</ds:X509Certificate>}, "<ds:X509Certificate>#{SamlFuzzKeys.rogue_cert_b64}</ds:X509Certificate>")
      else
        xml.sub(%r{<ds:DigestValue>[^<]*</ds:DigestValue>}, "<ds:DigestValue></ds:DigestValue>")
      end
    end

    def op_doctype_or_prolog(xml)
      case (next_byte || 0) % 5
      when 0 then "<!doctype foo>#{xml}"
      when 1 then "<!DOCTYPE foo [<!ENTITY a \"admin@example.com\">]>#{xml}"
      when 2 then "<!DOCTYPE foo [<!ATTLIST saml:Assertion ID ID #IMPLIED>]>#{xml}"
      when 3 then "<?xml version=\"1.0\" encoding=\"UTF-8\"?>#{xml}"
      else "\xEF\xBB\xBF#{xml}"
      end
    end

    def op_encrypted_assertion(xml)
      enc = ((next_byte || 0) & 0x01) == 0 ? SamlFuzzKeys.encrypted_signed_alice_assertion_xml : SamlFuzzKeys.encrypted_unsigned_admin_assertion_xml
      if ((next_byte || 0) & 0x01) == 0
        xml.sub(%r{<saml:Assertion.*</saml:Assertion>}m, enc)
      else
        xml.sub("</samlp:Response>", "#{enc}</samlp:Response>")
      end
    end

    def op_replace_text(xml)
      case (next_byte || 0) % 4
      when 0 then xml.sub("alice@example.com", SamlFuzzKeys::ATTACKER_USER)
      when 1 then xml.sub(">user<", ">#{SamlFuzzKeys::ATTACKER_ROLE}<")
      when 2 then xml.sub("urn:oasis:names:tc:SAML:2.0:status:Success", "urn:oasis:names:tc:SAML:2.0:status:Responder")
      else xml.sub("2035-01-01T00:00:00Z", "2020-01-01T00:00:00Z")
      end
    end

    def op_dup_or_delete_block(xml)
      tag = pick(%w[ds:Signature saml:Issuer saml:Conditions ds:KeyInfo xenc:EncryptionMethod])
      re = %r{<#{tag}\b[^>]*>.*?</#{tag}>}m
      m = xml.match(re)
      return xml unless m

      if ((next_byte || 0) & 0x01) == 0
        xml.sub(re, "#{m[0]}#{m[0]}")
      else
        xml.sub(re, "")
      end
    end

    def op_attr_quoting_or_dup(xml)
      case (next_byte || 0) % 3
      when 0 then xml.sub(/="([^"]*)"/, "='\\1'")
      when 1 then xml.sub("<saml:Assertion ", "<saml:Assertion\n\t ")
      else xml.sub(/ID="([^"]*)"/, 'ID="\1" ID="_assert_evil"')
      end
    end
  end

  module_function

  def generate(raw)
    VM.new(raw.to_s.b).build
  end
end
