package community.catalyst.linkkeys.localrp.kt

import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.time.Duration
import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import community.catalyst.linkkeys.localrp.Claims as JClaims
import community.catalyst.linkkeys.localrp.Encoding as JEncoding
import community.catalyst.linkkeys.localrp.LocalRp as JLocalRp
import community.catalyst.linkkeys.localrp.crypto.AeadSuite as JAeadSuite
import community.catalyst.linkkeys.localrp.crypto.Crypto as JCrypto
import community.catalyst.linkkeys.localrp.rpc.RpcEnvelope as JRpcEnvelope
import community.catalyst.linkkeys.localrp.testutil.FakeIdp
import community.catalyst.linkkeys.localrp.wire.Cbor as JCbor
import community.catalyst.linkkeys.localrp.wire.Codec as JCodec
import community.catalyst.linkkeys.localrp.wire.Types as JTypes

/**
 * Flow tests: [completeLocalLogin]'s full verification chain, end to end,
 * against a real (but locally spun up, fake-identity) LinkKeys IDP -- TLS 1.3,
 * the channel binding to a DNS-pinned key, CSIL-RPC framing, and all (the Java
 * SDK's `FakeIdp` test fixture). Only two things are faked: the DNS TXT
 * answers ([FakeDnsResolver], so no real network/DNS is touched) and the
 * IDP's identity itself (a throwaway ML-DSA-65 domain signing key generated
 * per test, not a real LinkKeys deployment). By default the callback arrives
 * as a form POST, as the current IDP sends it.
 *
 * The system under test throughout is this package's own [beginLocalLogin]
 * and [completeLocalLogin] -- the "fake IDP" side necessarily speaks the
 * underlying dependency's wire types directly (`community.catalyst.linkkeys.localrp.*`,
 * the Java SDK this project wraps -- see README's "Architecture decision"),
 * since playing the IDP means constructing exactly the bytes a real IDP would
 * send, which by definition sits below this package's own client-side API
 * surface. This mirrors the Java sibling's own `FlowTest`.
 */
class FlowTest {
    companion object {
        internal const val USER_DOMAIN = "example.test"
        private const val CALLBACK_URL = "http://localhost/callback"
        private const val DOMAIN_KEY_ID = "test-domain-key-1"
    }

    // -----------------------------------------------------------------
    // Test doubles
    // -----------------------------------------------------------------

    /** A [Transport] the test provides itself, proving the seam is genuinely injectable. */
    internal class TestTransport : Transport {
        override fun dial(hostPort: String): Socket {
            val idx = hostPort.lastIndexOf(':')
            val host = hostPort.substring(0, idx)
            val port = hostPort.substring(idx + 1).toInt()
            return try {
                val socket = Socket()
                socket.connect(InetSocketAddress(host, port), 5000)
                socket
            } catch (e: IOException) {
                throw LocalRpException.Network(NetworkErrorKind.TRANSPORT, e.message ?: "transport failed", e)
            }
        }
    }

    /** Canned DNS answers for exactly one domain. */
    internal class FakeDnsResolver(private val linkkeysTxt: String, private val apisTxt: String) : DnsResolver {
        override fun txtLookup(name: String): List<String> = when (name) {
            "_linkkeys.$USER_DOMAIN" -> listOf(linkkeysTxt)
            "_linkkeys_apis.$USER_DOMAIN" -> listOf(apisTxt)
            else -> throw LocalRpException.Dns(DnsErrorKind.NO_LINKKEYS_RECORD, "no fake record for $name")
        }
    }

    // -----------------------------------------------------------------
    // Fake IDP: the Java SDK's test fixture (TCP + TLS 1.3 + channel binding + CSIL-RPC)
    // -----------------------------------------------------------------

    /**
     * Start a fake IDP for [connections] connections that proves [USER_DOMAIN]
     * with the ML-DSA-65 seed [domainSeed], and answers each request with
     * `dispatch(service, op, payload)`. Returns the bound address.
     */
    internal fun spawnFakeIdp(domainSeed: ByteArray, connections: Int, dispatch: (String, String, ByteArray) -> JRpcEnvelope.Response): String =
        FakeIdp.start(USER_DOMAIN, domainSeed, connections, FakeIdp.BindMode.GOOD) { service, op, payload -> dispatch(service, op, payload) }.addr()

    // -----------------------------------------------------------------
    // Scenario construction
    // -----------------------------------------------------------------

    /** Whole seconds: a signed time (claim, revocation) must not carry a fraction. */
    private fun secs(instant: Instant): Instant = instant.truncatedTo(java.time.temporal.ChronoUnit.SECONDS)

    private fun fixedIdentity(now: Instant): LocalRpIdentity =
        generateLocalRpIdentity(appName = "Flow Test App", now = now.minus(Duration.ofDays(1)), lifetime = Duration.ofDays(3651))

    /** Every knob a failure-case test can turn, applied in this order: build the correct objects, then mutate, then sign/seal/serve. */
    private class Scenario {
        var mutatePayload: (JTypes.LocalRpCallbackPayload) -> JTypes.LocalRpCallbackPayload = { it }
        var mutateDomainKey: (JTypes.DomainPublicKey) -> JTypes.DomainPublicKey = { it }
        var mutateClaim: (JTypes.Claim) -> JTypes.Claim = { it }
        var mutateRedemption: (JTypes.LocalRpTicketRedemptionResponse) -> JTypes.LocalRpTicketRedemptionResponse = { it }
        /** `null` means "use the default single `handle` claim"; non-null replaces the claims list wholesale (may be empty). */
        var claimsOverride: List<JTypes.Claim>? = null
        /** `null` means "use [beginLocalLogin]'s defaults" (`["handle"]`). */
        var requiredClaimsOverride: List<String>? = null
        /** Additional domain keys served alongside the callback-signing key (e.g. revocation-quorum siblings). */
        var extraDomainKeys: List<JTypes.DomainPublicKey> = listOf()
        /** Revocation certificates the fake IDP's `get-revocations` route returns. */
        var revocations: List<JTypes.RevocationCertificate> = listOf()
        /** When true, `get-revocations` answers with a transport error instead of a response. */
        var dropRevocationsResponse: Boolean = false
        var dnsFingerprintOverride: String? = null
        /** How the fake IDP answers the bind frame of every connection. */
        var bindMode: FakeIdp.BindMode = FakeIdp.BindMode.GOOD
        /** True: the callback arrives as a form POST. False: the old GET with a query. */
        var postCallback: Boolean = true
        /** Set by runScenario: the requests the fake IDP received after a bind. */
        var requestsReceived: AtomicInteger? = null
        // get-domain-keys + get-revocations (always fetched) + redeem-claim-ticket.
        var expectedRequests: Int = 3
    }

    private fun runScenario(scenario: Scenario): VerifiedLocalLogin {
        val now = Instant.now()
        val identity = fixedIdentity(now)

        // Browser endpoint discovery is out of scope here (BrowserTest covers
        // it); fail the lookup so begin takes its https://<USER_DOMAIN>
        // fallback without a live DNS request.
        val begun = beginLocalLogin(
            identity, CALLBACK_URL, USER_DOMAIN, now,
            requiredClaims = scenario.requiredClaimsOverride ?: DefaultClaims.REQUIRED,
            dns = DnsResolver { name -> throw LocalRpException.Network(NetworkErrorKind.DNS, "no DNS in flow tests: $name") },
        )
        val pending = begun.pending

        val domainSigning = JCrypto.generateMlDsa65KeyPair()
        var domainKey = JTypes.DomainPublicKey(
            DOMAIN_KEY_ID,
            domainSigning.publicKey(),
            JCrypto.fingerprint(domainSigning.publicKey()),
            "ml_dsa_65",
            "sign",
            secs(now.minus(Duration.ofDays(30))),
            secs(now.plus(Duration.ofDays(365))),
            null,
            null,
            null,
        )
        domainKey = scenario.mutateDomainKey(domainKey)

        val claimTicket = ByteArray(32) { 7 }
        var payload = JLocalRp.buildLocalRpCallbackPayload(
            "user-1",
            USER_DOMAIN,
            claimTicket,
            identity.fingerprint,
            CALLBACK_URL,
            pending.nonce,
            pending.state,
            secs(now),
            secs(now.plus(Duration.ofMinutes(5))),
        )
        payload = scenario.mutatePayload(payload)

        val signedPayload = JLocalRp.signLocalRpCallbackPayload(payload, DOMAIN_KEY_ID, domainSigning.privateKeySeed())

        val encrypted = JLocalRp.sealLocalRpCallback(
            signedPayload,
            JAeadSuite.AES_256_GCM,
            identity.encryptionPublicKey,
            payload.audienceFingerprint(),
            payload.nonce(),
            payload.state(),
            payload.issuedAt(),
            payload.expiresAt(),
        )
        val encryptedToken = JEncoding.localRpEncryptedCallbackToUrlParam(encrypted)

        val claimSpec = JClaims.ClaimSpec(
            "claim-1", "handle", "flowtestuser".toByteArray(StandardCharsets.UTF_8), "user-1", USER_DOMAIN, null, secs(now),
        )
        var claim = JClaims.signClaim(claimSpec, listOf(JClaims.ClaimSigner(USER_DOMAIN, DOMAIN_KEY_ID, domainSigning.privateKeySeed())))
        claim = scenario.mutateClaim(claim)
        val claims = scenario.claimsOverride ?: listOf(claim)

        var redemptionResponse = JTypes.LocalRpTicketRedemptionResponse(
            "user-1", USER_DOMAIN, claims, secs(now.plus(Duration.ofHours(1))),
        )
        redemptionResponse = scenario.mutateRedemption(redemptionResponse)

        val servedDomainKeys = ArrayList<JTypes.DomainPublicKey>()
        servedDomainKeys.add(domainKey)
        servedDomainKeys.addAll(scenario.extraDomainKeys)
        val finalRedemptionResponse = redemptionResponse
        val server = FakeIdp.start(USER_DOMAIN, domainSigning.privateKeySeed(), scenario.expectedRequests, scenario.bindMode) { service, op, _ ->
            when ("$service/$op") {
                "DomainKeys/get-domain-keys" -> {
                    val resp = JTypes.GetDomainKeysResponse(USER_DOMAIN, servedDomainKeys, null)
                    JRpcEnvelope.Response.ok("GetDomainKeysResponse", JCodec.encodeGetDomainKeysResponse(resp))
                }
                "DomainKeys/get-revocations" -> {
                    if (scenario.dropRevocationsResponse) {
                        JRpcEnvelope.Response.transportError(JRpcEnvelope.Status.INTERNAL, "fake IDP deliberately fails get-revocations")
                    } else {
                        val resp = JTypes.GetRevocationsResponse(scenario.revocations)
                        JRpcEnvelope.Response.ok("GetRevocationsResponse", JCodec.encodeGetRevocationsResponse(resp))
                    }
                }
                "LocalRp/redeem-claim-ticket" ->
                    JRpcEnvelope.Response.ok("LocalRpTicketRedemptionResponse", JCodec.encodeLocalRpTicketRedemptionResponse(finalRedemptionResponse))
                else -> JRpcEnvelope.Response.transportError(JRpcEnvelope.Status.UNKNOWN_SERVICE_OR_OP, "fake IDP has no handler for $service/$op")
            }
        }
        scenario.requestsReceived = server.requestsReceived()
        val addr = server.addr()

        val realFingerprint = JCrypto.fingerprint(domainSigning.publicKey())
        val pinnedFingerprint = scenario.dnsFingerprintOverride ?: realFingerprint
        val linkkeysTxt = StringBuilder("v=lk1 fp=$pinnedFingerprint")
        // Extra domain keys (e.g. revocation-quorum siblings) must also be
        // DNS-pinned directly -- signing keys are only ever trusted when
        // their own fingerprint is in the pinned set.
        for (extra in scenario.extraDomainKeys) {
            linkkeysTxt.append(" fp=").append(extra.fingerprint())
        }
        val dns: DnsResolver = FakeDnsResolver(linkkeysTxt.toString(), "v=lk1 tcp=$addr")
        val transport: Transport = TestTransport()

        return if (scenario.postCallback) {
            // The IDP posts the form to the callback URL exactly as signed.
            completeLocalLoginFromFormPost(identity, pending, "encrypted_token=$encryptedToken", CALLBACK_URL, now, transport = transport, dns = dns)
        } else {
            completeLocalLogin(identity, pending, encryptedToken, "$CALLBACK_URL?encrypted_token=$encryptedToken", now, transport = transport, dns = dns)
        }
    }

    // -----------------------------------------------------------------
    // Tests
    // -----------------------------------------------------------------

    @Test
    fun happyPathReturnsVerifiedLogin() {
        val result = runScenario(Scenario())
        assertEquals("user-1", result.userId)
        assertEquals(USER_DOMAIN, result.userDomain)
        assertEquals(1, result.claims.size)
        assertEquals("handle", result.claims[0].claimType)
        assertEquals(64, result.localRpFingerprint.length)
        assertEquals(1, result.domainPublicKeys.size)
    }

    @Test
    fun wrongAudienceFingerprintIsRejected() {
        val s = Scenario()
        s.mutatePayload = { p ->
            JTypes.LocalRpCallbackPayload(p.userId(), p.userDomain(), p.claimTicket(), "b".repeat(64), p.callbackUrl(), p.nonce(), p.state(), p.issuedAt(), p.expiresAt())
        }
        // get-domain-keys + get-revocations only -- fails before redemption is ever attempted.
        s.expectedRequests = 2
        assertThrows(LocalRpException.Protocol::class.java) { runScenario(s) }
    }

    @Test
    fun wrongIssuerDomainIsRejected() {
        val s = Scenario()
        s.mutatePayload = { p ->
            JTypes.LocalRpCallbackPayload(p.userId(), "attacker.test", p.claimTicket(), p.audienceFingerprint(), p.callbackUrl(), p.nonce(), p.state(), p.issuedAt(), p.expiresAt())
        }
        s.expectedRequests = 2
        assertThrows(LocalRpException.Protocol::class.java) { runScenario(s) }
    }

    @Test
    fun nonceMismatchIsRejected() {
        val s = Scenario()
        val wrongNonce = ByteArray(32) { 0xEE.toByte() }
        s.mutatePayload = { p ->
            JTypes.LocalRpCallbackPayload(p.userId(), p.userDomain(), p.claimTicket(), p.audienceFingerprint(), p.callbackUrl(), wrongNonce, p.state(), p.issuedAt(), p.expiresAt())
        }
        s.expectedRequests = 2
        assertThrows(LocalRpException.Protocol::class.java) { runScenario(s) }
    }

    @Test
    fun expiredCallbackPayloadIsRejected() {
        val s = Scenario()
        s.mutatePayload = { p ->
            val n = Instant.now()
            JTypes.LocalRpCallbackPayload(
                p.userId(), p.userDomain(), p.claimTicket(), p.audienceFingerprint(), p.callbackUrl(), p.nonce(), p.state(),
                secs(n.minus(Duration.ofHours(2))), secs(n.minus(Duration.ofHours(1))),
            )
        }
        s.expectedRequests = 2
        assertThrows(LocalRpException.Protocol::class.java) { runScenario(s) }
    }

    @Test
    fun oldGetCallbackStillCompletes() {
        val s = Scenario()
        s.postCallback = false
        assertEquals("user-1", runScenario(s).userId)
    }

    @Test
    fun callbackFormBodyWithoutTheTokenIsInvalidInput() {
        for (bad in listOf("", "x=1", "encrypted_token=", "encrypted_token=a&encrypted_token=b")) {
            assertThrows(LocalRpException.InvalidInput::class.java, { encryptedTokenFromFormBody(bad) }, bad)
        }
        assertEquals("a b", encryptedTokenFromFormBody("x=1&encrypted_token=a+b"))
    }

    // -----------------------------------------------------------------
    // TCP channel binding: on every failure the client sends no request.
    // -----------------------------------------------------------------

    private fun assertBindingRefused(s: Scenario) {
        s.expectedRequests = 1
        val e = assertThrows(LocalRpException.Network::class.java) { runScenario(s) }
        assertEquals(NetworkErrorKind.CHANNEL_BINDING, e.kind, e.message)
        assertEquals(0, s.requestsReceived!!.get(), "a request was sent on an unbound channel")
    }

    @Test
    fun bindingKeyNotInDnsFingerprintSetIsRejected() {
        assertBindingRefused(Scenario().apply { dnsFingerprintOverride = "c".repeat(64) })
    }

    @Test
    fun bindingProofOverAnotherExporterIsRejected() {
        assertBindingRefused(Scenario().apply { bindMode = FakeIdp.BindMode.WRONG_EXPORTER })
    }

    @Test
    fun bindingProofWithTheClientRoleIsRejected() {
        assertBindingRefused(Scenario().apply { bindMode = FakeIdp.BindMode.WRONG_ROLE })
    }

    @Test
    fun bindingProofForAnotherDomainIsRejected() {
        assertBindingRefused(Scenario().apply { bindMode = FakeIdp.BindMode.WRONG_DOMAIN })
    }

    @Test
    fun bindingReplyThatConfirmsAnUnprovedClientDomainIsRejected() {
        assertBindingRefused(Scenario().apply { bindMode = FakeIdp.BindMode.UNEXPECTED_CLIENT_DOMAIN })
    }

    @Test
    fun bindingErrorStatusIsRejected() {
        assertBindingRefused(Scenario().apply { bindMode = FakeIdp.BindMode.ERROR_STATUS })
    }

    @Test
    fun revokedSigningKeyIsRejected() {
        val s = Scenario()
        s.mutateDomainKey = { k ->
            JTypes.DomainPublicKey(k.keyId(), k.publicKey(), k.fingerprint(), k.algorithm(), k.keyUsage(), k.createdAt(), k.expiresAt(), secs(Instant.now()), k.signedByKeyId(), k.keySignature())
        }
        s.expectedRequests = 2
        assertThrows(LocalRpException.Protocol::class.java) { runScenario(s) }
    }

    @Test
    fun tamperedClaimSignatureIsRejected() {
        val s = Scenario()
        s.mutateClaim = { c ->
            val sigs = ArrayList(c.signatures())
            if (sigs.isNotEmpty()) {
                val sig = sigs[0]
                val flipped = sig.signature().clone()
                flipped[0] = (flipped[0].toInt() xor 0xff).toByte()
                sigs[0] = JTypes.ClaimSignature(sig.domain(), sig.signedByKeyId(), flipped)
            }
            JTypes.Claim(c.claimId(), c.userId(), c.claimType(), c.claimValue(), sigs, c.attestedAt(), c.createdAt(), c.expiresAt(), c.revokedAt())
        }
        assertThrows(LocalRpException.ClaimVerification::class.java) { runScenario(s) }
    }

    // -----------------------------------------------------------------
    // Hostile-IDP tests (security review fixes: identity binding,
    // required-claims enforcement, fail-closed revocation fetching). Every
    // one of these proves the FAILURE is fail-closed through this package's
    // own public beginLocalLogin/completeLocalLogin API -- never a
    // "verified" result reaching app code.
    // -----------------------------------------------------------------

    @Test
    fun redemptionIdentityMismatchWithSignedPayloadIsRejected() {
        val s = Scenario()
        // The domain-signed callback payload vouches for "user-1", but the
        // (unsigned) redemption response claims a different user entirely --
        // a compromised/malicious IDP trying to swap in another identity
        // after the ticket was already redeemed for the real one.
        s.mutateRedemption = { r ->
            JTypes.LocalRpTicketRedemptionResponse("attacker-user", r.userDomain(), r.claims(), r.ticketExpiresAt())
        }
        val e = assertThrows(LocalRpException.Protocol::class.java) { runScenario(s) }
        assertEquals(ProtocolErrorKind.REDEMPTION_IDENTITY_MISMATCH, e.kind)
    }

    @Test
    fun redemptionDomainMismatchWithSignedPayloadIsRejected() {
        val s = Scenario()
        s.mutateRedemption = { r ->
            JTypes.LocalRpTicketRedemptionResponse(r.userId(), "attacker.test", r.claims(), r.ticketExpiresAt())
        }
        val e = assertThrows(LocalRpException.Protocol::class.java) { runScenario(s) }
        assertEquals(ProtocolErrorKind.REDEMPTION_IDENTITY_MISMATCH, e.kind)
    }

    @Test
    fun claimUserIdMismatchWithSignedPayloadIsRejected() {
        val s = Scenario()
        // The claim is validly signed, but for a DIFFERENT subject than the
        // user the domain-signed payload vouches for -- must never be
        // attributed to this login even though its signature verifies.
        s.mutateClaim = { c ->
            JTypes.Claim(c.claimId(), "attacker-user", c.claimType(), c.claimValue(), c.signatures(), c.attestedAt(), c.createdAt(), c.expiresAt(), c.revokedAt())
        }
        val e = assertThrows(LocalRpException.Protocol::class.java) { runScenario(s) }
        assertEquals(ProtocolErrorKind.CLAIM_IDENTITY_MISMATCH, e.kind)
    }

    @Test
    fun emptyClaimsWithNonEmptyRequiredClaimsIsRejected() {
        val s = Scenario()
        // The IDP redeems the ticket successfully but returns NO claims at
        // all, even though the pending login required "handle".
        s.claimsOverride = listOf()
        val e = assertThrows(LocalRpException.Protocol::class.java) { runScenario(s) }
        assertEquals(ProtocolErrorKind.REQUIRED_CLAIMS_NOT_SATISFIED, e.kind)
    }

    @Test
    fun insufficientClaimsMissingARequiredTypeIsRejected() {
        val s = Scenario()
        // Two claim types are required, but the IDP only ever attests one.
        s.requiredClaimsOverride = listOf("handle", "email")
        val e = assertThrows(LocalRpException.Protocol::class.java) { runScenario(s) }
        assertEquals(ProtocolErrorKind.REQUIRED_CLAIMS_NOT_SATISFIED, e.kind)
    }

    @Test
    fun getRevocationsErrorFailsClosed() {
        val s = Scenario()
        s.dropRevocationsResponse = true
        // get-domain-keys succeeds, get-revocations errors -- the login
        // must never proceed to redemption on a "best effort" basis.
        s.expectedRequests = 2
        val e = assertThrows(LocalRpException.Network::class.java) { runScenario(s) }
        assertEquals(NetworkErrorKind.REVOCATION_UNAVAILABLE, e.kind)
    }

    @Test
    fun certificateRevokedSigningKeyIsRejected() {
        val now = Instant.now()
        val sibling1 = JCrypto.generateMlDsa65KeyPair()
        val sibling2 = JCrypto.generateMlDsa65KeyPair()
        val sibling1KeyId = "sibling-key-1"
        val sibling2KeyId = "sibling-key-2"
        val sibling1Key = JTypes.DomainPublicKey(
            sibling1KeyId, sibling1.publicKey(), JCrypto.fingerprint(sibling1.publicKey()), "ml_dsa_65", "sign",
            secs(now.minus(Duration.ofDays(30))), secs(now.plus(Duration.ofDays(365))), null, null, null,
        )
        val sibling2Key = JTypes.DomainPublicKey(
            sibling2KeyId, sibling2.publicKey(), JCrypto.fingerprint(sibling2.publicKey()), "ml_dsa_65", "sign",
            secs(now.minus(Duration.ofDays(30))), secs(now.plus(Duration.ofDays(365))), null, null, null,
        )

        val s = Scenario()
        // Two sibling signing keys, both DNS-pinned alongside the real
        // callback-signing key (needed to satisfy the revocation quorum of 2).
        s.extraDomainKeys = listOf(sibling1Key, sibling2Key)
        // mutateDomainKey runs (inside runScenario) right after the real
        // callback-signing key is built -- it's the only place we learn that
        // key's actual key id/fingerprint, so build the quorum-verified
        // revocation certificate targeting it here and stash it directly
        // onto `s.revocations`, which the fake IDP's get-revocations route
        // reads lazily (after this mutator has already run). The canonical
        // signed payload (`CBOR([tag, target_key_id, target_fingerprint,
        // revoked_at, signing_domain])`) is rebuilt here via the public
        // `Cbor` wire helper -- the tag "linkkeys-key-revocation-v1alpha" is the
        // same protocol constant RevocationsConformanceTest asserts against
        // `revocations.json`; the underlying dependency's own payload
        // builder is a package-private white-box hook, not part of this
        // SDK's (or the Java SDK's) public surface.
        s.mutateDomainKey = { k ->
            val revokedAt = secs(now)
            val payload = JCbor.encode(
                JCbor.tuple(
                    JCbor.vtext("linkkeys-key-revocation-v1alpha"),
                    JCbor.vtext(k.keyId()),
                    JCbor.vtext(k.fingerprint()),
                    JCbor.signedTime(revokedAt),
                    JCbor.vtext(USER_DOMAIN),
                ),
            )
            val sig1 = JCrypto.signMlDsa65(payload, sibling1.privateKeySeed())
            val sig2 = JCrypto.signMlDsa65(payload, sibling2.privateKeySeed())
            s.revocations = listOf(
                JTypes.RevocationCertificate(
                    k.keyId(), k.fingerprint(), revokedAt,
                    listOf(
                        JTypes.ClaimSignature(USER_DOMAIN, sibling1KeyId, sig1),
                        JTypes.ClaimSignature(USER_DOMAIN, sibling2KeyId, sig2),
                    ),
                ),
            )
            k
        }
        // Fails at envelope verification (the signing key was just revoked
        // out of the trusted set) -- redemption is never attempted.
        s.expectedRequests = 2
        val e = assertThrows(LocalRpException.Protocol::class.java) { runScenario(s) }
        assertEquals(ProtocolErrorKind.KEY_NOT_FOUND, e.kind)
    }
}
