module github.com/catalystcommunity/linkkeys/sdks/regular-rp/go

go 1.26.4

// Dependency justification (AGENTS.md: "Every dependency is a liability.
// Justify each one."; docs/post-quantum-migration.md D11: an SDK may take a
// dependency for PQ crypto, declared here):
//
//   - github.com/catalystcommunity/csilgen/transports/go: the CSIL-RPC
//     envelope codec (RpcRequest/RpcResponse encode/decode) and stream
//     framing (StreamCarrier, 4-byte length-prefix) this SDK's transport.go
//     builds its channel-bound, API-key-authenticated calls over. Pinned to
//     the same commit sdks/local-rp/go already depends on, for one shared,
//     already-proven version across both LinkKeys Go SDKs rather than two
//     independently-drifting pins.
//   - github.com/cloudflare/circl: ML-DSA-65 (FIPS 204), the signature
//     algorithm of every LinkKeys key. Go 1.26 has ML-DSA only in
//     crypto/internal, with no public package. circl is Cloudflare's
//     maintained, widely used PQ library; it supports the pure mode with an
//     empty context, hedged signing, and the 32-byte seed form. X-Wing is NOT
//     taken from circl: crypto.go builds it from crypto/mlkem, crypto/ecdh
//     and crypto/sha3, and pq_test.go proves it with the X-Wing vectors.
//   - golang.org/x/crypto: needed for its chacha20poly1305 package —
//     liblinkkeys::application_keys::CHALLENGE_SEAL_SUITE (the sealed X-Wing
//     proof-of-possession challenge) is fixed to chacha20-poly1305, not
//     negotiated, and the standard library has no ChaCha20-Poly1305
//     implementation. Everything else this package needs (crypto/mlkem,
//     crypto/ecdh, crypto/ed25519 until the classical sunset, crypto/hkdf,
//     crypto/sha256, crypto/sha3, crypto/tls with ExportKeyingMaterial) is
//     standard library.
require (
	github.com/catalystcommunity/csilgen/transports/go v0.0.0-20260926220402-baec1dad191c
	github.com/cloudflare/circl v1.6.5
	golang.org/x/crypto v0.54.0
)

// golang.org/x/sys is a transitive dependency (x/crypto and circl use it for
// CPU feature detection), not something this SDK calls directly.
require golang.org/x/sys v0.47.0 // indirect
