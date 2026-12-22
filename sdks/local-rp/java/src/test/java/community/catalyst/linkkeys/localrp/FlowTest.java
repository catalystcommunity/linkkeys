package community.catalyst.linkkeys.localrp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.UnaryOperator;

import org.junit.jupiter.api.Test;

import community.catalyst.linkkeys.localrp.crypto.AeadSuite;
import community.catalyst.linkkeys.localrp.crypto.Crypto;
import community.catalyst.linkkeys.localrp.dns.DnsResolver;
import community.catalyst.linkkeys.localrp.rpc.RpcEnvelope;
import community.catalyst.linkkeys.localrp.rpc.Transport;
import community.catalyst.linkkeys.localrp.testutil.FakeIdp;
import community.catalyst.linkkeys.localrp.wire.Codec;
import community.catalyst.linkkeys.localrp.wire.Types.Claim;
import community.catalyst.linkkeys.localrp.wire.Types.ClaimSignature;
import community.catalyst.linkkeys.localrp.wire.Types.DomainPublicKey;
import community.catalyst.linkkeys.localrp.wire.Types.GetDomainKeysResponse;
import community.catalyst.linkkeys.localrp.wire.Types.GetRevocationsResponse;
import community.catalyst.linkkeys.localrp.wire.Types.LocalRpCallbackPayload;
import community.catalyst.linkkeys.localrp.wire.Types.LocalRpEncryptedCallback;
import community.catalyst.linkkeys.localrp.wire.Types.LocalRpTicketRedemptionResponse;
import community.catalyst.linkkeys.localrp.wire.Types.RevocationCertificate;
import community.catalyst.linkkeys.localrp.wire.Types.SignedLocalRpCallbackPayload;

/**
 * Flow tests: {@code completeLocalLogin}'s full verification chain, end to
 * end, against a real (but locally spun up, fake-identity) LinkKeys IDP
 * &mdash; TLS 1.3, the channel binding, CSIL-RPC framing, and all
 * ({@link FakeIdp}). Only two things are faked: the DNS TXT answers
 * ({@link FakeDnsResolver}, so no real network/DNS is touched) and the IDP's
 * identity itself (a throwaway ML-DSA-65 domain signing key per test). A
 * custom {@link Transport} ({@link TestTransport}) is used rather than
 * {@link community.catalyst.linkkeys.localrp.rpc.StdTransport} to show that
 * the seam is injectable; the TLS handshake, channel binding and RPC wire
 * format underneath it are this SDK's real production code paths
 * ({@code rpc/} package).
 *
 * <p>By default the callback arrives as a form POST, as the current IDP sends
 * it; {@link #oldGetCallbackStillCompletes} covers the old GET.
 */
class FlowTest {
    /** Whole seconds: a signed time (claim, revocation) must not carry a fraction. */
    private static Instant secs(Instant t) {
        return t.truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
    }

    static final String USER_DOMAIN = "example.test";
    private static final String CALLBACK_URL = "http://localhost/callback";
    private static final String DOMAIN_KEY_ID = "test-domain-key-1";

    // -----------------------------------------------------------------
    // Test doubles
    // -----------------------------------------------------------------

    /** A {@link Transport} the test provides itself, proving the seam is genuinely injectable. */
    static final class TestTransport implements Transport {
        @Override
        public Socket dial(String hostPort) {
            int idx = hostPort.lastIndexOf(':');
            String host = hostPort.substring(0, idx);
            int port = Integer.parseInt(hostPort.substring(idx + 1));
            try {
                Socket socket = new Socket();
                socket.connect(new InetSocketAddress(host, port), 5000);
                return socket;
            } catch (IOException e) {
                throw new SdkException(SdkException.Kind.TRANSPORT, e.getMessage(), e);
            }
        }
    }

    /** Canned DNS answers for exactly one domain. */
    static final class FakeDnsResolver implements DnsResolver {
        private final String linkkeysTxt;
        private final String apisTxt;

        FakeDnsResolver(String linkkeysTxt, String apisTxt) {
            this.linkkeysTxt = linkkeysTxt;
            this.apisTxt = apisTxt;
        }

        @Override
        public List<String> txtLookup(String name) {
            if (name.equals("_linkkeys." + USER_DOMAIN)) {
                return List.of(linkkeysTxt);
            }
            if (name.equals("_linkkeys_apis." + USER_DOMAIN)) {
                return List.of(apisTxt);
            }
            throw new SdkException(SdkException.Kind.DNS, "no fake record for " + name);
        }
    }

    // -----------------------------------------------------------------
    // Fake IDP (testutil.FakeIdp): TCP + TLS 1.3 + channel binding + CSIL-RPC
    // -----------------------------------------------------------------

    /**
     * Start a fake IDP for {@code connections} connections that proves
     * {@link #USER_DOMAIN} with the ML-DSA-65 seed {@code domainSeed}, and
     * return its address.
     */
    static String spawnFakeIdp(byte[] domainSeed, int connections, FakeIdp.Dispatch dispatch) throws Exception {
        return FakeIdp.start(USER_DOMAIN, domainSeed, connections, FakeIdp.BindMode.GOOD, dispatch).addr();
    }

    // -----------------------------------------------------------------
    // Scenario construction
    // -----------------------------------------------------------------

    private static Identity.LocalRpKeyMaterial fixedKeyMaterial(Instant now) {
        Identity.GenerateLocalRpIdentityConfig config =
                new Identity.GenerateLocalRpIdentityConfig("Flow Test App", now.minus(Duration.ofDays(1)));
        config.lifetime = Duration.ofDays(3651);
        return Identity.generateLocalRpIdentity(config);
    }

    /** Every knob a failure-case test can turn, applied in this order: build the correct objects, then mutate, then sign/seal/serve. */
    static final class Scenario {
        UnaryOperator<LocalRpCallbackPayload> mutatePayload = p -> p;
        UnaryOperator<DomainPublicKey> mutateDomainKey = k -> k;
        UnaryOperator<Claim> mutateClaim = c -> c;
        UnaryOperator<LocalRpTicketRedemptionResponse> mutateRedemption = r -> r;
        /** {@code null} means "use the default single {@code handle} claim"; non-null replaces the claims list wholesale (may be empty). */
        List<Claim> claimsOverride;
        /** {@code null} means "use {@code Begin}'s defaults" ({@code ["handle"]}). */
        List<String> requiredClaimsOverride;
        /** Additional domain keys served alongside the callback-signing key (e.g. revocation-quorum siblings). */
        List<DomainPublicKey> extraDomainKeys = List.of();
        /** Revocation certificates the fake IDP's {@code get-revocations} route returns. */
        List<RevocationCertificate> revocations = List.of();
        /** When true, {@code get-revocations} answers with a transport error instead of a response. */
        boolean dropRevocationsResponse = false;
        String dnsFingerprintOverride;
        /** How the fake IDP answers the bind frame of every connection. */
        FakeIdp.BindMode bindMode = FakeIdp.BindMode.GOOD;
        /** True: the callback arrives as a form POST (the current IDP). False: the old GET with a query. */
        boolean postCallback = true;
        /** Set by runScenario: the requests the fake IDP received after a bind. */
        java.util.concurrent.atomic.AtomicInteger requestsReceived;
        // get-domain-keys + get-revocations (FIX B: always fetched) + redeem-claim-ticket.
        int expectedRequests = 3;
    }

    private static Complete.VerifiedLocalLogin runScenario(Scenario scenario) throws Exception {
        Instant now = Instant.now();
        Identity.LocalRpKeyMaterial keyMaterial = fixedKeyMaterial(now);

        Begin.BeginLocalLoginConfig beginConfig =
                new Begin.BeginLocalLoginConfig(keyMaterial, CALLBACK_URL, USER_DOMAIN, now);
        beginConfig.requiredClaims = scenario.requiredClaimsOverride;
        // Browser endpoint discovery is out of scope here (BrowserTest covers
        // it); fail the lookup so begin takes its https://<USER_DOMAIN>
        // fallback without a live DNS request.
        beginConfig.dns = name -> {
            throw new SdkException(SdkException.Kind.DNS, "no DNS in flow tests: " + name);
        };
        Begin.BeginResult begun = Begin.beginLocalLogin(beginConfig);
        Begin.PendingLogin pending = begun.pending();

        Crypto.MlDsa65KeyPair domainSigning = Crypto.generateMlDsa65KeyPair();
        DomainPublicKey domainKey = new DomainPublicKey(
                DOMAIN_KEY_ID,
                domainSigning.publicKey(),
                Crypto.fingerprint(domainSigning.publicKey()),
                "ml_dsa_65",
                "sign",
                secs(now.minus(Duration.ofDays(30))),
                secs(now.plus(Duration.ofDays(365))),
                null,
                null,
                null);
        domainKey = scenario.mutateDomainKey.apply(domainKey);

        byte[] claimTicket = new byte[32];
        Arrays.fill(claimTicket, (byte) 7);
        LocalRpCallbackPayload payload = LocalRp.buildLocalRpCallbackPayload(
                "user-1",
                USER_DOMAIN,
                claimTicket,
                keyMaterial.fingerprint(),
                CALLBACK_URL,
                pending.nonce(),
                pending.state(),
                secs(now),
                secs(now.plus(Duration.ofMinutes(5))));
        payload = scenario.mutatePayload.apply(payload);

        SignedLocalRpCallbackPayload signedPayload =
                LocalRp.signLocalRpCallbackPayload(payload, DOMAIN_KEY_ID, domainSigning.privateKeySeed());

        LocalRpEncryptedCallback encrypted = LocalRp.sealLocalRpCallback(
                signedPayload,
                AeadSuite.AES_256_GCM,
                keyMaterial.encryptionPublicKey(),
                payload.audienceFingerprint(),
                payload.nonce(),
                payload.state(),
                payload.issuedAt(),
                payload.expiresAt());
        String encryptedToken = Encoding.localRpEncryptedCallbackToUrlParam(encrypted);

        Claims.ClaimSpec claimSpec = new Claims.ClaimSpec(
                "claim-1", "handle", "flowtestuser".getBytes(StandardCharsets.UTF_8), "user-1", USER_DOMAIN, null,
                secs(now));
        Claim claim = Claims.signClaim(
                claimSpec, List.of(new Claims.ClaimSigner(USER_DOMAIN, DOMAIN_KEY_ID, domainSigning.privateKeySeed())));
        claim = scenario.mutateClaim.apply(claim);
        List<Claim> claims = scenario.claimsOverride != null ? scenario.claimsOverride : List.of(claim);

        LocalRpTicketRedemptionResponse redemptionResponse = new LocalRpTicketRedemptionResponse(
                "user-1", USER_DOMAIN, claims, secs(now.plus(Duration.ofHours(1))));
        redemptionResponse = scenario.mutateRedemption.apply(redemptionResponse);

        DomainPublicKey domainKeyForWire = domainKey;
        LocalRpTicketRedemptionResponse finalRedemptionResponse = redemptionResponse;
        List<DomainPublicKey> servedDomainKeys = new ArrayList<>();
        servedDomainKeys.add(domainKeyForWire);
        servedDomainKeys.addAll(scenario.extraDomainKeys);
        FakeIdp.Server server = FakeIdp.start(
                USER_DOMAIN, domainSigning.privateKeySeed(), scenario.expectedRequests, scenario.bindMode,
                (service, op, reqPayload) -> {
            String route = service + "/" + op;
            if (route.equals("DomainKeys/get-domain-keys")) {
                GetDomainKeysResponse resp = new GetDomainKeysResponse(USER_DOMAIN, servedDomainKeys, null);
                return RpcEnvelope.Response.ok("GetDomainKeysResponse", Codec.encodeGetDomainKeysResponse(resp));
            }
            if (route.equals("DomainKeys/get-revocations")) {
                if (scenario.dropRevocationsResponse) {
                    return RpcEnvelope.Response.transportError(
                            RpcEnvelope.Status.INTERNAL, "fake IDP deliberately fails get-revocations");
                }
                GetRevocationsResponse resp = new GetRevocationsResponse(scenario.revocations);
                return RpcEnvelope.Response.ok("GetRevocationsResponse", Codec.encodeGetRevocationsResponse(resp));
            }
            if (route.equals("LocalRp/redeem-claim-ticket")) {
                return RpcEnvelope.Response.ok(
                        "LocalRpTicketRedemptionResponse",
                        Codec.encodeLocalRpTicketRedemptionResponse(finalRedemptionResponse));
            }
            return RpcEnvelope.Response.transportError(
                    RpcEnvelope.Status.UNKNOWN_SERVICE_OR_OP, "fake IDP has no handler for " + route);
        });
        scenario.requestsReceived = server.requestsReceived();
        String addr = server.addr();

        String realFingerprint = Crypto.fingerprint(domainSigning.publicKey());
        String pinnedFingerprint = scenario.dnsFingerprintOverride != null ? scenario.dnsFingerprintOverride : realFingerprint;
        StringBuilder linkkeysTxt = new StringBuilder("v=lk1 fp=").append(pinnedFingerprint);
        // Extra domain keys (e.g. revocation-quorum siblings) must also be
        // DNS-pinned directly -- signing keys are only ever trusted when
        // their own fingerprint is in the pinned set (Dns.trustKeys).
        for (DomainPublicKey extra : scenario.extraDomainKeys) {
            linkkeysTxt.append(" fp=").append(extra.fingerprint());
        }
        DnsResolver dns = new FakeDnsResolver(linkkeysTxt.toString(), "v=lk1 tcp=" + addr);
        Transport transport = new TestTransport();

        Complete.CompleteLocalLoginConfig config = scenario.postCallback
                // The IDP posts the form to the callback URL exactly as signed.
                ? Complete.configFromFormPost(
                        keyMaterial, pending, "encrypted_token=" + encryptedToken, CALLBACK_URL, now)
                : new Complete.CompleteLocalLoginConfig(
                        keyMaterial, pending, encryptedToken, CALLBACK_URL + "?encrypted_token=" + encryptedToken, now);
        config.transport = transport;
        config.dns = dns;
        return Complete.completeLocalLogin(config);
    }

    // -----------------------------------------------------------------
    // Tests
    // -----------------------------------------------------------------

    @Test
    void happyPathReturnsVerifiedLogin() throws Exception {
        Complete.VerifiedLocalLogin result = runScenario(new Scenario());
        assertEquals("user-1", result.userId());
        assertEquals(USER_DOMAIN, result.userDomain());
        assertEquals(1, result.claims().size());
        assertEquals("handle", result.claims().get(0).claimType());
        assertEquals(64, result.localRpFingerprint().length());
        assertEquals(1, result.domainPublicKeys().size());
    }

    @Test
    void wrongAudienceFingerprintIsRejected() throws Exception {
        Scenario s = new Scenario();
        s.mutatePayload = p -> new LocalRpCallbackPayload(
                p.userId(), p.userDomain(), p.claimTicket(), "b".repeat(64), p.callbackUrl(), p.nonce(), p.state(),
                p.issuedAt(), p.expiresAt());
        // get-domain-keys + get-revocations only -- fails before redemption is ever attempted.
        s.expectedRequests = 2;
        assertThrows(LocalRpError.class, () -> runScenario(s));
    }

    @Test
    void wrongIssuerDomainIsRejected() throws Exception {
        Scenario s = new Scenario();
        s.mutatePayload = p -> new LocalRpCallbackPayload(
                p.userId(), "attacker.test", p.claimTicket(), p.audienceFingerprint(), p.callbackUrl(), p.nonce(),
                p.state(), p.issuedAt(), p.expiresAt());
        s.expectedRequests = 2;
        assertThrows(LocalRpError.class, () -> runScenario(s));
    }

    @Test
    void nonceMismatchIsRejected() throws Exception {
        Scenario s = new Scenario();
        byte[] wrongNonce = new byte[32];
        Arrays.fill(wrongNonce, (byte) 0xEE);
        s.mutatePayload = p -> new LocalRpCallbackPayload(
                p.userId(), p.userDomain(), p.claimTicket(), p.audienceFingerprint(), p.callbackUrl(), wrongNonce,
                p.state(), p.issuedAt(), p.expiresAt());
        s.expectedRequests = 2;
        assertThrows(LocalRpError.class, () -> runScenario(s));
    }

    @Test
    void expiredCallbackPayloadIsRejected() throws Exception {
        Scenario s = new Scenario();
        s.mutatePayload = p -> {
            Instant n = Instant.now();
            return new LocalRpCallbackPayload(
                    p.userId(), p.userDomain(), p.claimTicket(), p.audienceFingerprint(), p.callbackUrl(), p.nonce(),
                    p.state(), secs(n.minus(Duration.ofHours(2))), secs(n.minus(Duration.ofHours(1))));
        };
        s.expectedRequests = 2;
        assertThrows(LocalRpError.class, () -> runScenario(s));
    }

    @Test
    void oldGetCallbackStillCompletes() throws Exception {
        Scenario s = new Scenario();
        s.postCallback = false;
        assertEquals("user-1", runScenario(s).userId());
    }

    // -----------------------------------------------------------------
    // TCP channel binding: on every failure the client sends no request.
    // -----------------------------------------------------------------

    private static void assertBindingRefused(Scenario s) {
        s.expectedRequests = 1;
        SdkException e = assertThrows(SdkException.class, () -> runScenario(s));
        assertEquals(SdkException.Kind.CHANNEL_BINDING, e.kind(), e.getMessage());
        assertEquals(0, s.requestsReceived.get(), "a request was sent on an unbound channel");
    }

    @Test
    void bindingKeyNotInDnsFingerprintSetIsRejected() {
        Scenario s = new Scenario();
        s.dnsFingerprintOverride = "c".repeat(64);
        assertBindingRefused(s);
    }

    @Test
    void bindingProofOverAnotherExporterIsRejected() {
        Scenario s = new Scenario();
        s.bindMode = FakeIdp.BindMode.WRONG_EXPORTER;
        assertBindingRefused(s);
    }

    @Test
    void bindingProofWithTheClientRoleIsRejected() {
        Scenario s = new Scenario();
        s.bindMode = FakeIdp.BindMode.WRONG_ROLE;
        assertBindingRefused(s);
    }

    @Test
    void bindingProofForAnotherDomainIsRejected() {
        Scenario s = new Scenario();
        s.bindMode = FakeIdp.BindMode.WRONG_DOMAIN;
        assertBindingRefused(s);
    }

    @Test
    void bindingReplyThatConfirmsAnUnprovedClientDomainIsRejected() {
        Scenario s = new Scenario();
        s.bindMode = FakeIdp.BindMode.UNEXPECTED_CLIENT_DOMAIN;
        assertBindingRefused(s);
    }

    @Test
    void bindingErrorStatusIsRejected() {
        Scenario s = new Scenario();
        s.bindMode = FakeIdp.BindMode.ERROR_STATUS;
        assertBindingRefused(s);
    }

    @Test
    void revokedSigningKeyIsRejected() throws Exception {
        Scenario s = new Scenario();
        s.mutateDomainKey = k -> new DomainPublicKey(
                k.keyId(), k.publicKey(), k.fingerprint(), k.algorithm(), k.keyUsage(), k.createdAt(), k.expiresAt(),
                secs(Instant.now()), k.signedByKeyId(), k.keySignature());
        s.expectedRequests = 2;
        assertThrows(LocalRpError.class, () -> runScenario(s));
    }

    @Test
    void tamperedClaimSignatureIsRejected() throws Exception {
        Scenario s = new Scenario();
        s.mutateClaim = c -> {
            var sigs = new ArrayList<>(c.signatures());
            if (!sigs.isEmpty()) {
                var sig = sigs.get(0);
                byte[] flipped = sig.signature().clone();
                flipped[0] ^= (byte) 0xff;
                sigs.set(0, new ClaimSignature(sig.domain(), sig.signedByKeyId(), flipped));
            }
            return new Claim(
                    c.claimId(), c.userId(), c.claimType(), c.claimValue(), sigs, c.attestedAt(), c.createdAt(),
                    c.expiresAt(), c.revokedAt());
        };
        assertThrows(ClaimError.class, () -> runScenario(s));
    }

    // -----------------------------------------------------------------
    // Hostile-IDP tests (security review fixes: identity binding,
    // required-claims enforcement, fail-closed revocation fetching).
    // -----------------------------------------------------------------

    @Test
    void redemptionIdentityMismatchWithSignedPayloadIsRejected() throws Exception {
        Scenario s = new Scenario();
        // The domain-signed callback payload vouches for "user-1", but the
        // (unsigned) redemption response claims a different user entirely --
        // a compromised/malicious IDP trying to swap in another identity
        // after the ticket was already redeemed for the real one.
        s.mutateRedemption = r -> new LocalRpTicketRedemptionResponse(
                "attacker-user", r.userDomain(), r.claims(), r.ticketExpiresAt());
        LocalRpError e = assertThrows(LocalRpError.class, () -> runScenario(s));
        assertEquals(LocalRpError.Kind.REDEMPTION_IDENTITY_MISMATCH, e.kind());
    }

    @Test
    void redemptionDomainMismatchWithSignedPayloadIsRejected() throws Exception {
        Scenario s = new Scenario();
        s.mutateRedemption = r -> new LocalRpTicketRedemptionResponse(
                r.userId(), "attacker.test", r.claims(), r.ticketExpiresAt());
        LocalRpError e = assertThrows(LocalRpError.class, () -> runScenario(s));
        assertEquals(LocalRpError.Kind.REDEMPTION_IDENTITY_MISMATCH, e.kind());
    }

    @Test
    void claimUserIdMismatchWithSignedPayloadIsRejected() throws Exception {
        Scenario s = new Scenario();
        // The claim is validly signed, but for a DIFFERENT subject than the
        // user the domain-signed payload vouches for -- must never be
        // attributed to this login even though its signature verifies.
        s.mutateClaim = c -> new Claim(
                c.claimId(), "attacker-user", c.claimType(), c.claimValue(), c.signatures(), c.attestedAt(),
                c.createdAt(), c.expiresAt(), c.revokedAt());
        LocalRpError e = assertThrows(LocalRpError.class, () -> runScenario(s));
        assertEquals(LocalRpError.Kind.CLAIM_IDENTITY_MISMATCH, e.kind());
    }

    @Test
    void emptyClaimsWithNonEmptyRequiredClaimsIsRejected() throws Exception {
        Scenario s = new Scenario();
        // The IDP redeems the ticket successfully but returns NO claims at
        // all, even though the pending login required "handle".
        s.claimsOverride = List.of();
        LocalRpError e = assertThrows(LocalRpError.class, () -> runScenario(s));
        assertEquals(LocalRpError.Kind.REQUIRED_CLAIMS_NOT_SATISFIED, e.kind());
    }

    @Test
    void insufficientClaimsMissingARequiredTypeIsRejected() throws Exception {
        Scenario s = new Scenario();
        // Two claim types are required, but the IDP only ever attests one.
        s.requiredClaimsOverride = List.of("handle", "email");
        LocalRpError e = assertThrows(LocalRpError.class, () -> runScenario(s));
        assertEquals(LocalRpError.Kind.REQUIRED_CLAIMS_NOT_SATISFIED, e.kind());
    }

    @Test
    void getRevocationsErrorFailsClosed() throws Exception {
        Scenario s = new Scenario();
        s.dropRevocationsResponse = true;
        // get-domain-keys succeeds, get-revocations errors -- the login
        // must never proceed to redemption on a "best effort" basis.
        s.expectedRequests = 2;
        SdkException e = assertThrows(SdkException.class, () -> runScenario(s));
        assertEquals(SdkException.Kind.REVOCATION_UNAVAILABLE, e.kind());
    }

    @Test
    void certificateRevokedSigningKeyIsRejected() throws Exception {
        Instant now = Instant.now();
        Crypto.MlDsa65KeyPair sibling1 = Crypto.generateMlDsa65KeyPair();
        Crypto.MlDsa65KeyPair sibling2 = Crypto.generateMlDsa65KeyPair();
        String sibling1KeyId = "sibling-key-1";
        String sibling2KeyId = "sibling-key-2";
        DomainPublicKey sibling1Key = new DomainPublicKey(
                sibling1KeyId, sibling1.publicKey(), Crypto.fingerprint(sibling1.publicKey()), "ml_dsa_65", "sign",
                secs(now.minus(Duration.ofDays(30))), secs(now.plus(Duration.ofDays(365))), null,
                null, null);
        DomainPublicKey sibling2Key = new DomainPublicKey(
                sibling2KeyId, sibling2.publicKey(), Crypto.fingerprint(sibling2.publicKey()), "ml_dsa_65", "sign",
                secs(now.minus(Duration.ofDays(30))), secs(now.plus(Duration.ofDays(365))), null,
                null, null);

        Scenario s = new Scenario();
        // Two sibling signing keys, both DNS-pinned alongside the real
        // callback-signing key (needed to satisfy Revocation.QUORUM = 2).
        s.extraDomainKeys = List.of(sibling1Key, sibling2Key);
        // mutateDomainKey runs (inside runScenario) right after the real
        // callback-signing key is built -- it's the only place we learn
        // that key's actual key id/fingerprint, so build the quorum-verified
        // revocation certificate targeting it here and stash it directly
        // onto `s.revocations`, which the fake IDP's get-revocations route
        // reads lazily (after this mutator has already run).
        s.mutateDomainKey = k -> {
            Instant revokedAt = secs(now);
            byte[] payload = Revocation.revocationPayload(k.keyId(), k.fingerprint(), revokedAt, USER_DOMAIN);
            byte[] sig1 = Crypto.signMlDsa65(payload, sibling1.privateKeySeed());
            byte[] sig2 = Crypto.signMlDsa65(payload, sibling2.privateKeySeed());
            s.revocations = List.of(new RevocationCertificate(
                    k.keyId(), k.fingerprint(), revokedAt,
                    List.of(
                            new ClaimSignature(USER_DOMAIN, sibling1KeyId, sig1),
                            new ClaimSignature(USER_DOMAIN, sibling2KeyId, sig2))));
            return k;
        };
        // Fails at envelope verification (the signing key was just revoked
        // out of the trusted set) -- redemption is never attempted.
        s.expectedRequests = 2;
        LocalRpError e = assertThrows(LocalRpError.class, () -> runScenario(s));
        assertEquals(LocalRpError.Kind.KEY_NOT_FOUND, e.kind());
    }
}
