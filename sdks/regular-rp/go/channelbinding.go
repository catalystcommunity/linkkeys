package regularrp

import (
	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
)

// TCP channel binding: the client side of the proof that the TCP server
// speaks for a domain. Mirrors crates/liblinkkeys/src/channel_binding.rs and
// the client steps of crates/linkkeys-rpc-client/src/binding.rs.
//
// The TLS certificate of a LinkKeys TCP endpoint is a throwaway self-signed
// certificate. It carries no trust, and this SDK does not pin it. After the
// TLS 1.3 handshake, both sides read 32 bytes of exporter output (label
// ChannelBindingExporterLabel, no context). The client's first frame is
// Handshake/bind. The server answers with a ChannelBindingProof: an ML-DSA-65
// signature by one of the domain's DNS-pinned signing keys over
// BindingPayload(domain, server, exporter). A man in the middle has two TLS
// sessions with two different exporter values, so it cannot relay a proof.

// Channel binding constants (crates/liblinkkeys/src/channel_binding.rs).
const (
	// ChannelBindingTag is the domain-separation tag of a binding signature.
	ChannelBindingTag = "linkkeys-tls-binding-v1alpha"
	// ChannelBindingExporterLabel is the TLS exporter label (RFC 8446
	// §7.5). The exporter has no context.
	ChannelBindingExporterLabel = "EXPORTER-linkkeys-binding"
	// ChannelBindingExporterLen is the number of exporter bytes a proof
	// covers.
	ChannelBindingExporterLen = 32
	// channelBindService and channelBindOp name the bind frame.
	channelBindService = "Handshake"
	channelBindOp      = "bind"
)

// BindingPayload is the canonical bytes that a binding signature covers: the
// deterministic CBOR array `[ChannelBindingTag, domain, role number,
// bstr(exporter)]`. Matches `liblinkkeys::channel_binding::binding_payload`.
func BindingPayload(domain string, role api.ChannelBindingRole, exporter []byte) []byte {
	return cborTuple(
		cborText(ChannelBindingTag),
		cborText(domain),
		cborInt(role.ToNumber()),
		cborBytesVal(exporter),
	)
}

// ChannelBindingError is a refused channel binding proof. The SDK sends no
// request on a connection whose binding fails.
type ChannelBindingError struct{ Detail string }

func (e *ChannelBindingError) Error() string { return "channel binding refused: " + e.Detail }

// VerifyBindingProof verifies a proof for expectedRole over this session's
// exporter. pinnedFingerprints is the DNS-pinned fingerprint set (`fp=`) of
// the domain. When expectedDomain is not empty, the proof must name that
// domain (ASCII case-insensitive). The fingerprint is recomputed from the
// proof's public key. It returns the domain that the proof names. Mirrors
// `liblinkkeys::channel_binding::verify_proof`.
func VerifyBindingProof(proof api.ChannelBindingProof, expectedRole api.ChannelBindingRole, expectedDomain string, exporter []byte, pinnedFingerprints []string) (string, error) {
	if len(exporter) != ChannelBindingExporterLen {
		return "", &ChannelBindingError{Detail: "exporter value has the wrong length"}
	}
	if proof.Role != expectedRole {
		return "", &ChannelBindingError{Detail: "proof has the wrong role"}
	}
	if expectedDomain != "" && !asciiEqualFold(proof.Domain, expectedDomain) {
		return "", &ChannelBindingError{Detail: "proof names another domain"}
	}
	fingerprint := Fingerprint(proof.PublicKey)
	pinned := false
	for _, f := range pinnedFingerprints {
		if asciiEqualFold(f, fingerprint) {
			pinned = true
			break
		}
	}
	if !pinned {
		return "", &ChannelBindingError{Detail: "key " + fingerprint + " is not in the pinned fingerprint set"}
	}
	if !isSigningAlgorithm(proof.Algorithm) {
		return "", &ChannelBindingError{Detail: "algorithm " + enumLabel(proof.Algorithm) + " cannot sign"}
	}
	if err := resolveAndVerify(proof.Algorithm, BindingPayload(proof.Domain, proof.Role, exporter), proof.Signature, proof.PublicKey); err != nil {
		return "", &ChannelBindingError{Detail: err.Error()}
	}
	return proof.Domain, nil
}
