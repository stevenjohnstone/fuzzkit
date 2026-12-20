# Security Policy

## Reporting a Vulnerability in `ruby-fuzzer` or `fuzzkit`

If you discover a security vulnerability in `ruby-fuzzer` itself (for example, container escape, command injection in the campaign CLI/runtime, or unsafe handling of untrusted crash artifacts during triage), please report it privately via **GitHub Security Advisories** on this repository rather than opening a public issue.

Please include:
- A clear description of the issue and affected component/file.
- Minimal reproduction steps.
- Any relevant runtime context (Ruby version, OS, container runtime).

## Vulnerabilities Found in Upstream Projects

`ruby-fuzzer` is a fuzzing framework used to discover bugs in third-party Ruby projects. Any security vulnerabilities discovered in upstream targets are reported privately to the respective upstream maintainers following their `SECURITY.md` policies and are **not** committed to this repository until publicly disclosed.

Once disclosed or fixed upstream, public findings are indexed in [`bugs/INDEX.md`](bugs/INDEX.md).

### Priority Claims (Commit-Reveal)

To prove independent discovery dates **after** coordinated disclosure without leaking any details during embargo, we may record opaque SHA-256 commitments in `bugs/CLAIMS.jsonl` (using [`bin/claim.rb`](bin/claim.rb)):

- Each commitment hashes the exact raw bytes of a private, gitignored `*.sealed.json` preimage containing the description and a 256-bit random nonce.
- Public entries contain only `{id, committed_at, sha256}` with sequential opaque IDs (`claim-0001`, …) — never target names or vulnerability classes.
- On release, `bugs/CLAIMS.jsonl` is attached to the GHCR release image via OCI 1.1 Referrers and signed with Cosign, anchoring the hashes in Sigstore's Rekor transparency log.
- After upstream publishes, anyone can verify the revealed preimage with `./bin/claim.rb verify <file>.sealed.json`.

## Verifying Published Container Images

Published multi-arch images (`ghcr.io/stevenjohnstone/fuzzkit`) are signed keyless via Sigstore Cosign (GitHub Actions OIDC) and include SLSA build provenance attestations:

```bash
# Verify Cosign signature (for latest builds or v* releases)
cosign verify ghcr.io/stevenjohnstone/fuzzkit:v0.1.0 \
  --certificate-identity-regexp='^https://github\.com/stevenjohnstone/fuzzkit/\.github/workflows/(container|release)\.yml@' \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com

# Verify GitHub SLSA build provenance attestation
gh attestation verify oci://ghcr.io/stevenjohnstone/fuzzkit:v0.1.0 \
  --owner stevenjohnstone

# Discover & pull attached OCI 1.1 release run-stats artifact (on v* releases)
oras discover ghcr.io/stevenjohnstone/fuzzkit:v0.1.0
```
