<?php

declare(strict_types=1);

namespace LinkKeys\LocalRp;

use Csilgen\Generated\ChannelBindingProof;
use Csilgen\Generated\ChannelBindingRole;
use Csilgen\Generated\ChannelBindRequest;
use Csilgen\Generated\ChannelBindResponse;
use Csilgen\Generated\KeyAlgorithm;

/**
 * The TCP channel binding proof (docs/post-quantum-migration.md §2.1).
 * Mirrors `crates/liblinkkeys/src/channel_binding.rs`. Pure: no I/O.
 *
 * The signed bytes are the deterministic CBOR array
 * `["linkkeys-tls-binding-v1alpha", domain, role_number, bstr(exporter)]`.
 * This SDK never speaks for a domain, so it only verifies server proofs.
 */
final class ChannelBinding
{
    public const TAG = 'linkkeys-tls-binding-v1alpha';
    public const BIND_SERVICE = 'Handshake';
    public const BIND_OP = 'bind';

    /** The bytes a binding proof signs. */
    public static function bindingPayload(string $domain, string $role, string $exporter): string
    {
        if (strlen($exporter) !== TlsSession::EXPORTER_LEN) {
            throw new \InvalidArgumentException('exporter must be 32 bytes');
        }
        return Cbor::encode([self::TAG, $domain, ChannelBindingRole::toNumber($role), Cbor::bytes($exporter)]);
    }

    /**
     * Check `$proof` for this session and return the domain that it proves.
     *
     * The checks: the role is `$expectedRole`; the domain is
     * `$expectedDomain` when one is given (case-insensitive); the SHA-256
     * fingerprint of the public key is in `$pinnedFingerprints` (the DNS
     * `fp=` set); the algorithm is a signing algorithm; and the signature
     * verifies over {@see self::bindingPayload} with this session's
     * `$exporter`. Ed25519 verifies only before the classical sunset, as in
     * `crypto.rs`.
     *
     * @param string[] $pinnedFingerprints
     */
    public static function verifyProof(
        ChannelBindingProof $proof,
        string $expectedRole,
        ?string $expectedDomain,
        string $exporter,
        array $pinnedFingerprints,
        ?\DateTimeImmutable $now = null
    ): string {
        if ($proof->role !== $expectedRole) {
            throw new ChannelBindingError('channel binding proof has the wrong role');
        }
        if ($expectedDomain !== null && strcasecmp((string) $proof->domain, $expectedDomain) !== 0) {
            throw new ChannelBindingError('channel binding proof names another domain');
        }
        $fingerprint = Crypto::fingerprint((string) $proof->publicKey);
        $pinned = false;
        foreach ($pinnedFingerprints as $fp) {
            if (strcasecmp($fp, $fingerprint) === 0) {
                $pinned = true;
                break;
            }
        }
        if (!$pinned) {
            throw new ChannelBindingError('channel binding key is not DNS-pinned');
        }
        if (!in_array($proof->algorithm, [KeyAlgorithm::ML_DSA_65, KeyAlgorithm::ED25519], true)) {
            throw new ChannelBindingError("channel binding algorithm {$proof->algorithm} refused");
        }
        try {
            Crypto::verifyWithAlgorithm(
                $proof->algorithm,
                self::bindingPayload((string) $proof->domain, $proof->role, $exporter),
                (string) $proof->signature,
                (string) $proof->publicKey,
                $now
            );
        } catch (UnsupportedAlgorithmError $e) {
            throw new ChannelBindingError("channel binding algorithm {$proof->algorithm} refused", 0, $e);
        } catch (CryptoError $e) {
            throw new ChannelBindingError('channel binding signature does not verify', 0, $e);
        }
        return (string) $proof->domain;
    }

    /**
     * Make a proof. Only test servers use this: the SDK proves no domain.
     *
     * @internal
     */
    public static function makeProof(string $domain, string $role, string $exporter, string $publicKey, string $seed): ChannelBindingProof
    {
        return new ChannelBindingProof([
            'domain' => $domain,
            'role' => $role,
            'algorithm' => KeyAlgorithm::ML_DSA_65,
            'public_key' => $publicKey,
            'signature' => Pq::mlDsa65Sign(self::bindingPayload($domain, $role, $exporter), $seed),
        ]);
    }

    // -------------------------------------------------------------------
    // Wire (hand-written, like Wire.php)
    // -------------------------------------------------------------------

    public static function encodeBindRequest(ChannelBindRequest $v): string
    {
        $out = [];
        if ($v->clientProof !== null) {
            $out['client_proof'] = self::proofToMap($v->clientProof);
        }
        return Cbor::encodeMap($out);
    }

    public static function decodeBindRequest(string $bytes): ChannelBindRequest
    {
        $m = Cbor::decode($bytes);
        if (!is_array($m)) {
            throw new CborException('ChannelBindRequest: expected a map');
        }
        $proof = $m['client_proof'] ?? null;
        return new ChannelBindRequest(['client_proof' => $proof === null ? null : self::proofFromMap($proof)]);
    }

    public static function encodeBindResponse(ChannelBindResponse $v): string
    {
        $out = ['server_proof' => self::proofToMap($v->serverProof)];
        if ($v->clientDomain !== null) {
            $out['client_domain'] = $v->clientDomain;
        }
        return Cbor::encodeMap($out);
    }

    public static function decodeBindResponse(string $bytes): ChannelBindResponse
    {
        $m = Cbor::decode($bytes);
        if (!is_array($m) || !isset($m['server_proof'])) {
            throw new CborException('ChannelBindResponse: missing server_proof');
        }
        $clientDomain = $m['client_domain'] ?? null;
        if ($clientDomain !== null && !is_string($clientDomain)) {
            throw new CborException('ChannelBindResponse: client_domain must be text');
        }
        return new ChannelBindResponse([
            'server_proof' => self::proofFromMap($m['server_proof']),
            'client_domain' => $clientDomain,
        ]);
    }

    /** @return array<string,mixed> */
    private static function proofToMap(ChannelBindingProof $p): array
    {
        return [
            'domain' => $p->domain,
            'role' => ChannelBindingRole::toNumber($p->role),
            'algorithm' => Wire::keyAlgorithmToWire($p->algorithm),
            'public_key' => Cbor::bytes($p->publicKey),
            'signature' => Cbor::bytes($p->signature),
        ];
    }

    /** @param mixed $m */
    private static function proofFromMap($m): ChannelBindingProof
    {
        if (!is_array($m)) {
            throw new CborException('ChannelBindingProof: expected a map');
        }
        foreach (['domain', 'public_key', 'signature'] as $field) {
            if (!isset($m[$field]) || !is_string($m[$field])) {
                throw new CborException("ChannelBindingProof: missing {$field}");
            }
        }
        try {
            $role = ChannelBindingRole::fromNumber($m['role'] ?? null);
        } catch (\InvalidArgumentException $e) {
            throw new CborException('ChannelBindingProof: unknown role', 0, $e);
        }
        return new ChannelBindingProof([
            'domain' => $m['domain'],
            'role' => $role,
            'algorithm' => Wire::keyAlgorithmFromWire($m['algorithm'] ?? null),
            'public_key' => $m['public_key'],
            'signature' => $m['signature'],
        ]);
    }
}

final class ChannelBindingError extends TlsError
{
}
