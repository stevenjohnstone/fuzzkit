# frozen_string_literal: true

require "minitest/autorun"
require "json"
require "open3"
require "tmpdir"

class ClaimTest < Minitest::Test
  BIN = File.expand_path("../../bin/claim.rb", __dir__)

  def test_create_is_opaque_and_verify_detects_tampering
    Dir.mktmpdir do |dir|
      claims = File.join(dir, "CLAIMS.jsonl")
      sealed_dir = File.join(dir, "claims")
      secret = "Secret bug in example-gem parse_foo at line 42\n"

      out, err, st = Open3.capture3(
        RbConfig.ruby, BIN, "create", "-",
        "--claims", claims, "--sealed-dir", sealed_dir, "--label", "example-gem-rce",
        stdin_data: secret
      )
      assert st.success?, "create failed: #{err}"
      assert_includes out, "Created claim-0001"

      # Public commitment leaks neither statement nor label
      raw_public = File.read(claims)
      refute_includes raw_public, "example-gem"
      refute_includes raw_public, "parse_foo"
      row = JSON.parse(raw_public.lines.first)
      assert_equal %w[committed_at id sha256], row.keys.sort
      assert_equal "claim-0001", row["id"]
      assert_match(/\A[0-9a-f]{64}\z/, row["sha256"])

      # Sealed preimage exists, has 256-bit nonce, and verifies cleanly
      sealed_path = File.join(sealed_dir, "claim-0001.sealed.json")
      assert File.file?(sealed_path)
      sealed = JSON.parse(File.read(sealed_path))
      assert_match(/\A[0-9a-f]{64}\z/, sealed["nonce"])
      assert_equal secret, sealed["statement"]

      v_out, v_err, v_st = Open3.capture3(RbConfig.ruby, BIN, "verify", sealed_path, "--claims", claims)
      assert v_st.success?, "verify failed: #{v_err}"
      assert_includes v_out, "VERIFIED:"

      # Sequential ID increments
      _, _, st2 = Open3.capture3(
        RbConfig.ruby, BIN, "create", "-",
        "--claims", claims, "--sealed-dir", sealed_dir,
        stdin_data: "another finding"
      )
      assert st2.success?
      assert_equal "claim-0002", JSON.parse(File.readlines(claims)[1])["id"]

      # Any 1-byte tamper breaks verification
      File.write(sealed_path, File.read(sealed_path).sub("line 42", "line 43"))
      _, _, t_st = Open3.capture3(RbConfig.ruby, BIN, "verify", sealed_path, "--claims", claims)
      refute t_st.success?, "tampered sealed file must fail verification"
    end
  end
end
