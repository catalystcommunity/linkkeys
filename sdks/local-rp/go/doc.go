// Package localrp is the Go SDK for LinkKeys' DNS-less local RP identity
// mode (dns-less-local-rp-design.md at the repo root — read it first; this
// package implements its "SDK API Shape" section, Go-idiomatically adapted).
//
// This mode lets a locally-installed app (a LAN jukebox, a desktop tool, a
// self-hosted service with no public DNS) use LinkKeys for login without
// running its own DNS-pinned relying party. The app's identity is the
// fingerprint of a locally-generated signing key (SSH-host-key style), not a
// domain.
//
// The signing key is ML-DSA-65 and the encryption key is X-Wing. Each
// private key is a 32-byte seed.
//
// # Quickstart
//
//	// Once, at install/setup time — persist the returned bytes with
//	// ordinary application-secret care (see "Security notes" below).
//	config := localrp.GenerateLocalRpIdentityConfig{AppName: "My LAN Jukebox", Now: time.Now()}
//	identity, err := localrp.GenerateLocalRpIdentity(config)
//	storedBytes, err := localrp.LocalRpIdentityToBytes(identity)
//
//	// At each start. A classical (Ed25519/X25519) bundle from an older SDK
//	// is re-keyed: save the new bundle, then delete the old one.
//	loaded, err := localrp.LoadLocalRpIdentity(storedBytes, config)
//	identity = loaded.Identity
//
//	// Per login attempt:
//	redirect, pending, err := localrp.BeginLocalLogin(localrp.BeginLocalLoginConfig{
//		KeyMaterial: identity,
//		CallbackURL: "http://jukebox.lan:8080/auth/callback",
//		UserDomain:  "example.com",
//		Now:         time.Now(),
//	})
//	// App: persist `pending` (a plain JSON-taggable struct — put it in a
//	// server-side session), then serve redirect.Form.AutoSubmitHTML(): a
//	// form POST of signed_request to the IDP (a post-quantum request is
//	// too long for a URL). The form's host comes from browser endpoint
//	// discovery: [BeginLocalLogin] reads `_linkkeys_apis.<UserDomain>` and
//	// uses its `https=` endpoint (falling back to `https://<UserDomain>`
//	// when discovery fails). Set BeginLocalLoginConfig.DNS to inject a
//	// resolver (tests, hardened resolvers); nil uses the system resolver.
//
//	// On callback: the IDP posts the form field `encrypted_token` to the
//	// callback URL (for one release, a GET with ?encrypted_token= also
//	// works). arrivedURL is the full URL the request arrived at.
//	encryptedToken, err := localrp.EncryptedTokenFromRequest(r)
//	verified, err := localrp.CompleteLocalLogin(localrp.CompleteLocalLoginConfig{
//		KeyMaterial:    identity,
//		Pending:        pending,
//		EncryptedToken: encryptedToken,
//		ArrivedURL:     arrivedURL,
//		Now:            time.Now(),
//	})
//	// `verified` carries user id/domain, claims, domain keys used, the
//	// local RP fingerprint, and expirations — session creation, local user
//	// records, and authorization are all the app's own responsibility.
//
//	// A cross-site POST does not carry SameSite=Lax/Strict cookies: a
//	// cookie that finds the pending login must be SameSite=None; Secure.
//
// # Storage and single-use responsibilities this SDK assigns to the app
//
//   - Key material: persist the bytes from [LocalRpIdentityToBytes] with
//     ordinary application-secret care (same tier as a database credential
//     or API key).
//   - [PendingLogin]: persist it between [BeginLocalLogin] and
//     [CompleteLocalLogin], and discard it after one completion attempt.
//     This package owns no storage and cannot enforce single-use itself.
//   - Sessions, local user records, authorization: entirely the app's. This
//     package returns verified protocol facts; it never creates a session or
//     writes to an app database.
//
// # Security notes
//
//   - Revoking this local RP identity at the IDP kills future logins AND any
//     outstanding claim tickets immediately (redemption re-checks approval
//     status every time) — but it does NOT reach into sessions the app
//     already minted from a prior successful login. Session lifecycle is
//     the app's to manage.
//   - Key rotation is not supported as a continuity operation: generating a
//     new identity means a new fingerprint and re-approval at every LinkKeys
//     domain. There is no "same app, new key" story in this protocol
//     version.
//   - Domain keys and revocations fetched over the network are only ever
//     trusted after DNS `fp=` pinning ([FetchDomainKeys]) — an
//     unpinned/unauthenticated key can never reach the verification chain.
//   - Each TCP connection is TLS 1.3 with a throwaway server certificate.
//     Before it sends a request, the SDK makes the server prove its domain
//     over the TLS exporter with a key in the DNS `fp=` set (channel
//     binding, [VerifyChannelBindingProof]). On any failure it closes the
//     connection and sends nothing.
//   - The default DNS resolver is the OS-configured system resolver; LAN
//     resolver spoofing is an accepted, documented tradeoff for this mode.
//     Inject a hardened [DnsResolver] if your deployment needs more.
//   - The default [Transport] ([StdTransport]) dials whatever address DNS
//     returns, including private/loopback/LAN addresses — that is the
//     entire point of this mode. Set its Policy field to
//     [AddressPolicyPublicOnly] to opt into a stricter SSRF-guard posture.
package localrp
