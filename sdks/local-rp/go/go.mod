module github.com/catalystcommunity/linkkeys/sdks/local-rp/go

go 1.26.4

// Dependency justification (AGENTS.md: "Every dependency is a liability.
// Justify each one."):
//
//   - github.com/catalystcommunity/csilgen/transports/go: the CSIL-RPC
//     envelope codec (RpcRequest/RpcResponse encode/decode) and stream
//     framing (StreamCarrier, 4-byte length-prefix) this SDK's rpc.go builds
//     its channel-bound TLS calls over. This is csilgen's own hand-maintained
//     reference transport library for the language (see
//     dns-less-local-rp-design.md, "SDK Layout and Tooling" /
//     csilgen/transports/README.md) — the same pattern the Rust reference
//     SDK follows via `csilgen-transport` (vendored there; resolved here as
//     a normal, tagged-by-commit Go module dependency straight from the
//     public catalystcommunity/csilgen repo, since Go's module proxy
//     resolves nested-module subdirectories by commit pseudo-version without
//     needing a vendored copy or a release tag). Reused rather than
//     reimplemented because hand-rolling CSIL-RPC framing a second time would
//     be exactly the kind of duplicated, easy-to-drift wire logic this
//     library exists to prevent.
//   - golang.org/x/crypto: needed for its chacha20poly1305 package — the
//     design doc's Language Crypto Matrix Go row is "Strong, zero deps" for
//     the mandatory aes-256-gcm baseline (crypto/sha3, crypto/hkdf,
//     crypto/aes+cipher, crypto/ecdh and crypto/ed25519 are all standard
//     library), and calls out "x/crypto/chacha20poly1305 only if the optional
//     suite is implemented" — which this SDK does (both registry suites,
//     matching the Rust reference SDK and the conformance vectors). This is
//     the golang.org/x/ suite maintained by the Go team itself, not a
//     third-party crate; no alternative avoids a dependency here since the
//     standard library has no ChaCha20-Poly1305 implementation.
//   - github.com/cloudflare/circl: ML-DSA-65 (FIPS 204, sign/mldsa/mldsa65)
//     signatures and the X-Wing KEM (kem/xwing), the post-quantum algorithms
//     of every LinkKeys key (docs/post-quantum-migration.md). Go 1.26's
//     standard library has ML-KEM (crypto/mlkem) and hybrid HPKE, but no
//     ML-DSA and no X-Wing with its fixed combiner and 32-byte seed keys.
//     CIRCL is Cloudflare's maintained, audited post-quantum library; the
//     regular-RP Go bindings use the same version. pq_internal_test.go checks
//     it against the NIST ACVP ML-DSA-65 and X-Wing draft known answers that
//     liblinkkeys uses. Pinned to v1.6.5.
require (
	github.com/catalystcommunity/csilgen/transports/go v0.0.0-20260926220402-baec1dad191c
	github.com/cloudflare/circl v1.6.5
	golang.org/x/crypto v0.54.0
)

// golang.org/x/sys is chacha20poly1305's own transitive dependency (its
// assembly-optimized code paths on some architectures) — not something this
// SDK calls directly.
require golang.org/x/sys v0.47.0 // indirect
