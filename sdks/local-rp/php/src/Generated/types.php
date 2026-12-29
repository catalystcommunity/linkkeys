<?php

namespace Csilgen\Generated;

/** Generated CSIL value classes. */
class CheckResult
{
    /** @var mixed */
    public $result;

    /** @var mixed */
    public $entries;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->result = array_key_exists('result', $values) ? $values['result'] : null;
        $this->entries = array_key_exists('entries', $values) ? $values['entries'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'result' => $this->result,
            'entries' => $this->entries,
        );
    }
}

final class KeyAlgorithm
{
    const ED25519 = 'ed25519';
    const X25519 = 'x25519';
    const ML_DSA_65 = 'ml_dsa_65';
    const X_WING = 'x_wing';

    private static $byNumber = array(1 => self::ED25519, 2 => self::X25519, 3 => self::ML_DSA_65, 4 => self::X_WING);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown KeyAlgorithm member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown KeyAlgorithm number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class KeyUsage
{
    const SIGN = 'sign';
    const ENCRYPT = 'encrypt';
    const AGREE = 'agree';

    private static $byNumber = array(1 => self::SIGN, 2 => self::ENCRYPT, 3 => self::AGREE);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown KeyUsage member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown KeyUsage number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class AeadSuite
{
    const AES_256_GCM = 'aes_256_gcm';
    const CHACHA20_POLY1305 = 'chacha20_poly1305';

    private static $byNumber = array(1 => self::AES_256_GCM, 2 => self::CHACHA20_POLY1305);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown AeadSuite member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown AeadSuite number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class ClaimValueType
{
    const TEXT = 'text';
    const URL = 'url';
    const EMAIL = 'email';
    const BOOL = 'bool';
    const INT = 'int';
    const FLOAT = 'float';
    const DECIMAL = 'decimal';
    const DATE = 'date';
    const TIMESTAMP = 'timestamp';
    const OPAQUE = 'opaque';

    private static $byNumber = array(1 => self::TEXT, 2 => self::URL, 3 => self::EMAIL, 4 => self::BOOL, 5 => self::INT, 6 => self::FLOAT, 7 => self::DECIMAL, 8 => self::DATE, 9 => self::TIMESTAMP, 10 => self::OPAQUE);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown ClaimValueType member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown ClaimValueType number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class SetRule
{
    const USER_SELF = 'user_self';
    const IDP_ON_REQUEST = 'idp_on_request';
    const TRUSTED_ISSUER_ONLY = 'trusted_issuer_only';
    const ADMIN_ONLY = 'admin_only';
    const DENY = 'deny';

    private static $byNumber = array(1 => self::USER_SELF, 2 => self::IDP_ON_REQUEST, 3 => self::TRUSTED_ISSUER_ONLY, 4 => self::ADMIN_ONLY, 5 => self::DENY);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown SetRule member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown SetRule number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class SigningRule
{
    const SELF_SIGNED = 'self_signed';
    const VERIFIED = 'verified';
    const ATTESTED = 'attested';
    const UNSIGNED = 'unsigned';

    private static $byNumber = array(1 => self::SELF_SIGNED, 2 => self::VERIFIED, 3 => self::ATTESTED, 4 => self::UNSIGNED);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown SigningRule member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown SigningRule number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class SetClaimOutcome
{
    const SIGNED = 'signed';
    const STORED_UNSIGNED = 'stored_unsigned';
    const VERIFICATION_REQUIRED = 'verification_required';
    const QUEUED = 'queued';

    private static $byNumber = array(1 => self::SIGNED, 2 => self::STORED_UNSIGNED, 3 => self::VERIFICATION_REQUIRED, 4 => self::QUEUED);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown SetClaimOutcome member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown SetClaimOutcome number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class ReleaseDisposition
{
    const FORCED_ALLOW = 'forced_allow';
    const FORCED_DENY = 'forced_deny';

    private static $byNumber = array(1 => self::FORCED_ALLOW, 2 => self::FORCED_DENY);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown ReleaseDisposition member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown ReleaseDisposition number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class ConsentRowPolicy
{
    const USER = 'user';
    const FORCED_ALLOW = 'forced_allow';
    const FORCED_DENY = 'forced_deny';

    private static $byNumber = array(1 => self::USER, 2 => self::FORCED_ALLOW, 3 => self::FORCED_DENY);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown ConsentRowPolicy member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown ConsentRowPolicy number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class ClaimApprovalStatus
{
    const PENDING = 'pending';
    const APPROVED = 'approved';
    const REJECTED = 'rejected';

    private static $byNumber = array(1 => self::PENDING, 2 => self::APPROVED, 3 => self::REJECTED);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown ClaimApprovalStatus member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown ClaimApprovalStatus number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class PinRecheckOutcome
{
    const FIRST_SEEN = 'first_seen';
    const UNCHANGED = 'unchanged';
    const ROTATED = 'rotated';
    const MISMATCH = 'mismatch';
    const ERROR = 'error';

    private static $byNumber = array(1 => self::FIRST_SEEN, 2 => self::UNCHANGED, 3 => self::ROTATED, 4 => self::MISMATCH, 5 => self::ERROR);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown PinRecheckOutcome member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown PinRecheckOutcome number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class NotificationPurpose
{
    const VERIFY_CONTACT = 'verify_contact';
    const RESET_PASSWORD = 'reset_password';

    private static $byNumber = array(1 => self::VERIFY_CONTACT, 2 => self::RESET_PASSWORD);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown NotificationPurpose member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown NotificationPurpose number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class NotificationChannel
{
    const EMAIL = 'email';

    private static $byNumber = array(1 => self::EMAIL);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown NotificationChannel member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown NotificationChannel number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class DestinationKind
{
    const EMAIL = 'email';

    private static $byNumber = array(1 => self::EMAIL);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown DestinationKind member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown DestinationKind number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class LocalRpPolicy
{
    const DISABLED = 'disabled';
    const ADMIN_APPROVAL_REQUIRED = 'admin_approval_required';
    const ALLOW_BY_DEFAULT = 'allow_by_default';

    private static $byNumber = array(1 => self::DISABLED, 2 => self::ADMIN_APPROVAL_REQUIRED, 3 => self::ALLOW_BY_DEFAULT);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown LocalRpPolicy member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown LocalRpPolicy number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class LocalRpStatus
{
    const PENDING = 'pending';
    const APPROVED = 'approved';
    const DENIED = 'denied';
    const REVOKED = 'revoked';

    private static $byNumber = array(1 => self::PENDING, 2 => self::APPROVED, 3 => self::DENIED, 4 => self::REVOKED);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown LocalRpStatus member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown LocalRpStatus number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class LocalRpAdmission
{
    const CONSENT = 'consent';
    const PENDING = 'pending';
    const BLOCKED = 'blocked';

    private static $byNumber = array(1 => self::CONSENT, 2 => self::PENDING, 3 => self::BLOCKED);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown LocalRpAdmission member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown LocalRpAdmission number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class AppAccessMode
{
    const ALLOW = 'allow';
    const DENY = 'deny';

    private static $byNumber = array(1 => self::ALLOW, 2 => self::DENY);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown AppAccessMode member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown AppAccessMode number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class AppAccessTargetKind
{
    const EVERYONE = 'everyone';
    const USER = 'user';
    const GROUP = 'group';
    const CLAIM = 'claim';

    private static $byNumber = array(1 => self::EVERYONE, 2 => self::USER, 3 => self::GROUP, 4 => self::CLAIM);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown AppAccessTargetKind member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown AppAccessTargetKind number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class ClaimOperator
{
    const PRESENT = 'present';
    const ABSENT = 'absent';
    const EQUALS = 'equals';
    const AGE_UNDER = 'age_under';
    const AGE_AT_LEAST = 'age_at_least';

    private static $byNumber = array(1 => self::PRESENT, 2 => self::ABSENT, 3 => self::EQUALS, 4 => self::AGE_UNDER, 5 => self::AGE_AT_LEAST);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown ClaimOperator member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown ClaimOperator number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class ApplicationKeyChallengePurpose
{
    const ADD = 'add';
    const RENEW = 'renew';

    private static $byNumber = array(1 => self::ADD, 2 => self::RENEW);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown ApplicationKeyChallengePurpose member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown ApplicationKeyChallengePurpose number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class AuthFlow
{
    const LOGIN = 'login';
    const CLAIMS_UPDATE = 'claims_update';

    private static $byNumber = array(1 => self::LOGIN, 2 => self::CLAIMS_UPDATE);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown AuthFlow member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown AuthFlow number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class RpCacheStatus
{
    const FRESH = 'fresh';
    const REFRESHED = 'refreshed';
    const STALE = 'stale';

    private static $byNumber = array(1 => self::FRESH, 2 => self::REFRESHED, 3 => self::STALE);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown RpCacheStatus member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown RpCacheStatus number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class AccountKind
{
    const HUMAN = 'human';
    const APPLICATION = 'application';

    private static $byNumber = array(1 => self::HUMAN, 2 => self::APPLICATION);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown AccountKind member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown AccountKind number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class RpErrorCode
{
    const NOT_APPLICATION_ACCOUNT = 'not_application_account';
    const APPLICATION_MISMATCH = 'application_mismatch';
    const APPLICATION_USER_LIMIT = 'application_user_limit';
    const BAD_REQUEST = 'bad_request';
    const UPSTREAM_FAILED = 'upstream_failed';
    const INTERNAL = 'internal';
    const REQUIRED_CLAIM_UNVERIFIED = 'required_claim_unverified';

    private static $byNumber = array(1 => self::NOT_APPLICATION_ACCOUNT, 2 => self::APPLICATION_MISMATCH, 3 => self::APPLICATION_USER_LIMIT, 4 => self::BAD_REQUEST, 5 => self::UPSTREAM_FAILED, 6 => self::INTERNAL, 7 => self::REQUIRED_CLAIM_UNVERIFIED);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown RpErrorCode member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown RpErrorCode number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class IssuedClaimOutcome
{
    const DEPOSITED = 'deposited';
    const HANDOFF = 'handoff';
    const SKIPPED = 'skipped';
    const FAILED = 'failed';

    private static $byNumber = array(1 => self::DEPOSITED, 2 => self::HANDOFF, 3 => self::SKIPPED, 4 => self::FAILED);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown IssuedClaimOutcome member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown IssuedClaimOutcome number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class ApplicationClaimSetter
{
    const ADMINISTRATOR = 'administrator';
    const ACCOUNT_OWNER = 'account_owner';

    private static $byNumber = array(1 => self::ADMINISTRATOR, 2 => self::ACCOUNT_OWNER);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown ApplicationClaimSetter member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown ApplicationClaimSetter number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class DeviceKeyProtection
{
    const HARDWARE = 'hardware';
    const OS_KEYSTORE = 'os_keystore';
    const SOFTWARE = 'software';

    private static $byNumber = array(1 => self::HARDWARE, 2 => self::OS_KEYSTORE, 3 => self::SOFTWARE);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown DeviceKeyProtection member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown DeviceKeyProtection number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class DeviceEnrollmentState
{
    const ENROLLED = 'enrolled';
    const REVOKED = 'revoked';
    const UNKNOWN = 'unknown';

    private static $byNumber = array(1 => self::ENROLLED, 2 => self::REVOKED, 3 => self::UNKNOWN);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown DeviceEnrollmentState member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown DeviceEnrollmentState number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class DeviceAuthorizeRefusalCode
{
    const CONSENT_REQUIRED = 'consent_required';
    const MORE_FACTORS_REQUIRED = 'more_factors_required';
    const SIGN_IN_REQUIRED = 'sign_in_required';

    private static $byNumber = array(1 => self::CONSENT_REQUIRED, 2 => self::MORE_FACTORS_REQUIRED, 3 => self::SIGN_IN_REQUIRED);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown DeviceAuthorizeRefusalCode member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown DeviceAuthorizeRefusalCode number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

final class AuthenticationMethod
{
    const PASSWORD = 'password';
    const DEVICE = 'device';

    private static $byNumber = array(1 => self::PASSWORD, 2 => self::DEVICE);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown AuthenticationMethod member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown AuthenticationMethod number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

class HelloRequest
{
    /** @var mixed */
    public $name;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->name = array_key_exists('name', $values) ? $values['name'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'name' => $this->name,
        );
    }
}

class HelloResponse
{
    /** @var mixed */
    public $greeting;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->greeting = array_key_exists('greeting', $values) ? $values['greeting'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'greeting' => $this->greeting,
        );
    }
}

class GuestbookEntry
{
    /** @var mixed */
    public $id;

    /** @var mixed */
    public $name;

    /** @var mixed */
    public $createdAt;

    /** @var mixed */
    public $updatedAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->id = array_key_exists('id', $values) ? $values['id'] : null;
        $this->name = array_key_exists('name', $values) ? $values['name'] : null;
        $this->createdAt = array_key_exists('created_at', $values) ? $values['created_at'] : null;
        $this->updatedAt = array_key_exists('updated_at', $values) ? $values['updated_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'id' => $this->id,
            'name' => $this->name,
            'created_at' => $this->createdAt,
            'updated_at' => $this->updatedAt,
        );
    }
}

class CreateGuestbookRequest
{
    /** @var mixed */
    public $name;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->name = array_key_exists('name', $values) ? $values['name'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'name' => $this->name,
        );
    }
}

class UpdateGuestbookRequest
{
    /** @var mixed */
    public $id;

    /** @var mixed */
    public $name;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->id = array_key_exists('id', $values) ? $values['id'] : null;
        $this->name = array_key_exists('name', $values) ? $values['name'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'id' => $this->id,
            'name' => $this->name,
        );
    }
}

class DeleteGuestbookRequest
{
    /** @var mixed */
    public $id;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->id = array_key_exists('id', $values) ? $values['id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'id' => $this->id,
        );
    }
}

class DeleteGuestbookResponse
{
    /** @var mixed */
    public $success;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->success = array_key_exists('success', $values) ? $values['success'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'success' => $this->success,
        );
    }
}

class GuestbookListRequest
{
    /** @var mixed */
    public $offset;

    /** @var mixed */
    public $limit;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->offset = array_key_exists('offset', $values) ? $values['offset'] : null;
        $this->limit = array_key_exists('limit', $values) ? $values['limit'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'offset' => $this->offset,
            'limit' => $this->limit,
        );
    }
}

class GuestbookListResponse
{
    /** @var mixed */
    public $entries;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->entries = array_key_exists('entries', $values) ? $values['entries'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'entries' => $this->entries,
        );
    }
}

class EmptyRequest
{
    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
        );
    }
}

class DomainPublicKey
{
    /** @var mixed */
    public $keyId;

    /** @var mixed */
    public $publicKey;

    /** @var mixed */
    public $fingerprint;

    /** @var mixed */
    public $algorithm;

    /** @var mixed */
    public $keyUsage;

    /** @var mixed */
    public $createdAt;

    /** @var mixed */
    public $expiresAt;

    /** @var mixed */
    public $revokedAt;

    /** @var mixed */
    public $signedByKeyId;

    /** @var mixed */
    public $keySignature;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->keyId = array_key_exists('key_id', $values) ? $values['key_id'] : null;
        $this->publicKey = array_key_exists('public_key', $values) ? $values['public_key'] : null;
        $this->fingerprint = array_key_exists('fingerprint', $values) ? $values['fingerprint'] : null;
        $this->algorithm = array_key_exists('algorithm', $values) ? $values['algorithm'] : null;
        $this->keyUsage = array_key_exists('key_usage', $values) ? $values['key_usage'] : null;
        $this->createdAt = array_key_exists('created_at', $values) ? $values['created_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
        $this->revokedAt = array_key_exists('revoked_at', $values) ? $values['revoked_at'] : null;
        $this->signedByKeyId = array_key_exists('signed_by_key_id', $values) ? $values['signed_by_key_id'] : null;
        $this->keySignature = array_key_exists('key_signature', $values) ? $values['key_signature'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'key_id' => $this->keyId,
            'public_key' => $this->publicKey,
            'fingerprint' => $this->fingerprint,
            'algorithm' => $this->algorithm,
            'key_usage' => $this->keyUsage,
            'created_at' => $this->createdAt,
            'expires_at' => $this->expiresAt,
            'revoked_at' => $this->revokedAt,
            'signed_by_key_id' => $this->signedByKeyId,
            'key_signature' => $this->keySignature,
        );
    }
}

class GetDomainKeysResponse
{
    /** @var mixed */
    public $domain;

    /** @var mixed */
    public $keys;

    /** @var mixed */
    public $recentRevocationsAvailable;

    /** @var mixed */
    public $successions;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->domain = array_key_exists('domain', $values) ? $values['domain'] : null;
        $this->keys = array_key_exists('keys', $values) ? $values['keys'] : null;
        $this->recentRevocationsAvailable = array_key_exists('recent_revocations_available', $values) ? $values['recent_revocations_available'] : null;
        $this->successions = array_key_exists('successions', $values) ? $values['successions'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'domain' => $this->domain,
            'keys' => $this->keys,
            'recent_revocations_available' => $this->recentRevocationsAvailable,
            'successions' => $this->successions,
        );
    }
}

class KeySuccession
{
    /** @var mixed */
    public $domain;

    /** @var mixed */
    public $newFingerprint;

    /** @var mixed */
    public $retiredFingerprint;

    /** @var mixed */
    public $at;

    /** @var mixed */
    public $signatures;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->domain = array_key_exists('domain', $values) ? $values['domain'] : null;
        $this->newFingerprint = array_key_exists('new_fingerprint', $values) ? $values['new_fingerprint'] : null;
        $this->retiredFingerprint = array_key_exists('retired_fingerprint', $values) ? $values['retired_fingerprint'] : null;
        $this->at = array_key_exists('at', $values) ? $values['at'] : null;
        $this->signatures = array_key_exists('signatures', $values) ? $values['signatures'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'domain' => $this->domain,
            'new_fingerprint' => $this->newFingerprint,
            'retired_fingerprint' => $this->retiredFingerprint,
            'at' => $this->at,
            'signatures' => $this->signatures,
        );
    }
}

class KeySuccessionSignature
{
    /** @var mixed */
    public $signedByFingerprint;

    /** @var mixed */
    public $signature;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signedByFingerprint = array_key_exists('signed_by_fingerprint', $values) ? $values['signed_by_fingerprint'] : null;
        $this->signature = array_key_exists('signature', $values) ? $values['signature'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signed_by_fingerprint' => $this->signedByFingerprint,
            'signature' => $this->signature,
        );
    }
}

final class ChannelBindingRole
{
    const SERVER = 'server';
    const CLIENT = 'client';

    private static $byNumber = array(1 => self::SERVER, 2 => self::CLIENT);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown ChannelBindingRole member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown ChannelBindingRole number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

class ChannelBindingProof
{
    /** @var mixed */
    public $domain;

    /** @var mixed */
    public $role;

    /** @var mixed */
    public $algorithm;

    /** @var mixed */
    public $publicKey;

    /** @var mixed */
    public $signature;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->domain = array_key_exists('domain', $values) ? $values['domain'] : null;
        $this->role = array_key_exists('role', $values) ? $values['role'] : null;
        $this->algorithm = array_key_exists('algorithm', $values) ? $values['algorithm'] : null;
        $this->publicKey = array_key_exists('public_key', $values) ? $values['public_key'] : null;
        $this->signature = array_key_exists('signature', $values) ? $values['signature'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'domain' => $this->domain,
            'role' => $this->role,
            'algorithm' => $this->algorithm,
            'public_key' => $this->publicKey,
            'signature' => $this->signature,
        );
    }
}

class ChannelBindRequest
{
    /** @var mixed */
    public $clientProof;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->clientProof = array_key_exists('client_proof', $values) ? $values['client_proof'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'client_proof' => $this->clientProof,
        );
    }
}

class ChannelBindResponse
{
    /** @var mixed */
    public $serverProof;

    /** @var mixed */
    public $clientDomain;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->serverProof = array_key_exists('server_proof', $values) ? $values['server_proof'] : null;
        $this->clientDomain = array_key_exists('client_domain', $values) ? $values['client_domain'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'server_proof' => $this->serverProof,
            'client_domain' => $this->clientDomain,
        );
    }
}

class GetRevocationsRequest
{
    /** @var mixed */
    public $since;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->since = array_key_exists('since', $values) ? $values['since'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'since' => $this->since,
        );
    }
}

class GetRevocationsResponse
{
    /** @var mixed */
    public $revocations;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->revocations = array_key_exists('revocations', $values) ? $values['revocations'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'revocations' => $this->revocations,
        );
    }
}

class RecheckPinsRequest
{
    /** @var mixed */
    public $domain;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->domain = array_key_exists('domain', $values) ? $values['domain'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'domain' => $this->domain,
        );
    }
}

class PinRecheckResult
{
    /** @var mixed */
    public $domain;

    /** @var mixed */
    public $outcome;

    /** @var mixed */
    public $message;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->domain = array_key_exists('domain', $values) ? $values['domain'] : null;
        $this->outcome = array_key_exists('outcome', $values) ? $values['outcome'] : null;
        $this->message = array_key_exists('message', $values) ? $values['message'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'domain' => $this->domain,
            'outcome' => $this->outcome,
            'message' => $this->message,
        );
    }
}

class RecheckPinsResponse
{
    /** @var mixed */
    public $results;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->results = array_key_exists('results', $values) ? $values['results'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'results' => $this->results,
        );
    }
}

class UserPublicKey
{
    /** @var mixed */
    public $keyId;

    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $publicKey;

    /** @var mixed */
    public $fingerprint;

    /** @var mixed */
    public $algorithm;

    /** @var mixed */
    public $keyUsage;

    /** @var mixed */
    public $createdAt;

    /** @var mixed */
    public $expiresAt;

    /** @var mixed */
    public $revokedAt;

    /** @var mixed */
    public $signedByKeyId;

    /** @var mixed */
    public $keySignature;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->keyId = array_key_exists('key_id', $values) ? $values['key_id'] : null;
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->publicKey = array_key_exists('public_key', $values) ? $values['public_key'] : null;
        $this->fingerprint = array_key_exists('fingerprint', $values) ? $values['fingerprint'] : null;
        $this->algorithm = array_key_exists('algorithm', $values) ? $values['algorithm'] : null;
        $this->keyUsage = array_key_exists('key_usage', $values) ? $values['key_usage'] : null;
        $this->createdAt = array_key_exists('created_at', $values) ? $values['created_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
        $this->revokedAt = array_key_exists('revoked_at', $values) ? $values['revoked_at'] : null;
        $this->signedByKeyId = array_key_exists('signed_by_key_id', $values) ? $values['signed_by_key_id'] : null;
        $this->keySignature = array_key_exists('key_signature', $values) ? $values['key_signature'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'key_id' => $this->keyId,
            'user_id' => $this->userId,
            'public_key' => $this->publicKey,
            'fingerprint' => $this->fingerprint,
            'algorithm' => $this->algorithm,
            'key_usage' => $this->keyUsage,
            'created_at' => $this->createdAt,
            'expires_at' => $this->expiresAt,
            'revoked_at' => $this->revokedAt,
            'signed_by_key_id' => $this->signedByKeyId,
            'key_signature' => $this->keySignature,
        );
    }
}

class GetUserKeysRequest
{
    /** @var mixed */
    public $userId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
        );
    }
}

class GetUserKeysResponse
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $domain;

    /** @var mixed */
    public $keys;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->domain = array_key_exists('domain', $values) ? $values['domain'] : null;
        $this->keys = array_key_exists('keys', $values) ? $values['keys'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'domain' => $this->domain,
            'keys' => $this->keys,
        );
    }
}

class ClaimSignature
{
    /** @var mixed */
    public $domain;

    /** @var mixed */
    public $signedByKeyId;

    /** @var mixed */
    public $signature;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->domain = array_key_exists('domain', $values) ? $values['domain'] : null;
        $this->signedByKeyId = array_key_exists('signed_by_key_id', $values) ? $values['signed_by_key_id'] : null;
        $this->signature = array_key_exists('signature', $values) ? $values['signature'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'domain' => $this->domain,
            'signed_by_key_id' => $this->signedByKeyId,
            'signature' => $this->signature,
        );
    }
}

class RevocationCertificate
{
    /** @var mixed */
    public $targetKeyId;

    /** @var mixed */
    public $targetFingerprint;

    /** @var mixed */
    public $revokedAt;

    /** @var mixed */
    public $signatures;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->targetKeyId = array_key_exists('target_key_id', $values) ? $values['target_key_id'] : null;
        $this->targetFingerprint = array_key_exists('target_fingerprint', $values) ? $values['target_fingerprint'] : null;
        $this->revokedAt = array_key_exists('revoked_at', $values) ? $values['revoked_at'] : null;
        $this->signatures = array_key_exists('signatures', $values) ? $values['signatures'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'target_key_id' => $this->targetKeyId,
            'target_fingerprint' => $this->targetFingerprint,
            'revoked_at' => $this->revokedAt,
            'signatures' => $this->signatures,
        );
    }
}

class Claim
{
    /** @var mixed */
    public $claimId;

    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $claimValue;

    /** @var mixed */
    public $signatures;

    /** @var mixed */
    public $attestedAt;

    /** @var mixed */
    public $createdAt;

    /** @var mixed */
    public $expiresAt;

    /** @var mixed */
    public $revokedAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimId = array_key_exists('claim_id', $values) ? $values['claim_id'] : null;
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->claimValue = array_key_exists('claim_value', $values) ? $values['claim_value'] : null;
        $this->signatures = array_key_exists('signatures', $values) ? $values['signatures'] : null;
        $this->attestedAt = array_key_exists('attested_at', $values) ? $values['attested_at'] : null;
        $this->createdAt = array_key_exists('created_at', $values) ? $values['created_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
        $this->revokedAt = array_key_exists('revoked_at', $values) ? $values['revoked_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_id' => $this->claimId,
            'user_id' => $this->userId,
            'claim_type' => $this->claimType,
            'claim_value' => $this->claimValue,
            'signatures' => $this->signatures,
            'attested_at' => $this->attestedAt,
            'created_at' => $this->createdAt,
            'expires_at' => $this->expiresAt,
            'revoked_at' => $this->revokedAt,
        );
    }
}

class GetUserClaimsRequest
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $token;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->token = array_key_exists('token', $values) ? $values['token'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'token' => $this->token,
        );
    }
}

class GetUserClaimsResponse
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $domain;

    /** @var mixed */
    public $claims;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->domain = array_key_exists('domain', $values) ? $values['domain'] : null;
        $this->claims = array_key_exists('claims', $values) ? $values['claims'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'domain' => $this->domain,
            'claims' => $this->claims,
        );
    }
}

final class VerifyingParty
{
    const HOME_DOMAIN = 'home_domain';
    const RP_DOMAIN = 'rp_domain';

    private static $byNumber = array(1 => self::HOME_DOMAIN, 2 => self::RP_DOMAIN);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown VerifyingParty member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown VerifyingParty number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

class RequestedClaim
{
    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $datatype;

    /** @var mixed */
    public $verifiedBy;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->datatype = array_key_exists('datatype', $values) ? $values['datatype'] : null;
        $this->verifiedBy = array_key_exists('verified_by', $values) ? $values['verified_by'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
            'datatype' => $this->datatype,
            'verified_by' => $this->verifiedBy,
        );
    }
}

class ClaimRequest
{
    /** @var mixed */
    public $required;

    /** @var mixed */
    public $optional;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->required = array_key_exists('required', $values) ? $values['required'] : null;
        $this->optional = array_key_exists('optional', $values) ? $values['optional'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'required' => $this->required,
            'optional' => $this->optional,
        );
    }
}

class AuthenticationRequirements
{
    /** @var mixed */
    public $minimumFactorCount;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->minimumFactorCount = array_key_exists('minimum_factor_count', $values) ? $values['minimum_factor_count'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'minimum_factor_count' => $this->minimumFactorCount,
        );
    }
}

class AuthFlowContext
{
    /** @var mixed */
    public $flow;

    /** @var mixed */
    public $priorSession;

    /** @var mixed */
    public $requestReason;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->flow = array_key_exists('flow', $values) ? $values['flow'] : null;
        $this->priorSession = array_key_exists('prior_session', $values) ? $values['prior_session'] : null;
        $this->requestReason = array_key_exists('request_reason', $values) ? $values['request_reason'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'flow' => $this->flow,
            'prior_session' => $this->priorSession,
            'request_reason' => $this->requestReason,
        );
    }
}

class ConsentGrant
{
    /** @var mixed */
    public $grantId;

    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $audience;

    /** @var mixed */
    public $claimTypes;

    /** @var mixed */
    public $issuedAt;

    /** @var mixed */
    public $expiresAt;

    /** @var mixed */
    public $revokedAt;

    /** @var mixed */
    public $application;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->grantId = array_key_exists('grant_id', $values) ? $values['grant_id'] : null;
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->audience = array_key_exists('audience', $values) ? $values['audience'] : null;
        $this->claimTypes = array_key_exists('claim_types', $values) ? $values['claim_types'] : null;
        $this->issuedAt = array_key_exists('issued_at', $values) ? $values['issued_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
        $this->revokedAt = array_key_exists('revoked_at', $values) ? $values['revoked_at'] : null;
        $this->application = array_key_exists('application', $values) ? $values['application'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'grant_id' => $this->grantId,
            'user_id' => $this->userId,
            'subject_domain' => $this->subjectDomain,
            'audience' => $this->audience,
            'claim_types' => $this->claimTypes,
            'issued_at' => $this->issuedAt,
            'expires_at' => $this->expiresAt,
            'revoked_at' => $this->revokedAt,
            'application' => $this->application,
        );
    }
}

class SignedConsentGrant
{
    /** @var mixed */
    public $grant;

    /** @var mixed */
    public $signatures;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->grant = array_key_exists('grant', $values) ? $values['grant'] : null;
        $this->signatures = array_key_exists('signatures', $values) ? $values['signatures'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'grant' => $this->grant,
            'signatures' => $this->signatures,
        );
    }
}

class DomainClaim
{
    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $claimValue;

    /** @var mixed */
    public $signatures;

    /** @var mixed */
    public $attestedAt;

    /** @var mixed */
    public $expiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->claimValue = array_key_exists('claim_value', $values) ? $values['claim_value'] : null;
        $this->signatures = array_key_exists('signatures', $values) ? $values['signatures'] : null;
        $this->attestedAt = array_key_exists('attested_at', $values) ? $values['attested_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
            'claim_value' => $this->claimValue,
            'signatures' => $this->signatures,
            'attested_at' => $this->attestedAt,
            'expires_at' => $this->expiresAt,
        );
    }
}

class SigningRequest
{
    /** @var mixed */
    public $requestId;

    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $issuerDomain;

    /** @var mixed */
    public $requestedClaimTypes;

    /** @var mixed */
    public $nonce;

    /** @var mixed */
    public $issuedAt;

    /** @var mixed */
    public $expiresAt;

    /** @var mixed */
    public $callback;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->requestId = array_key_exists('request_id', $values) ? $values['request_id'] : null;
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->issuerDomain = array_key_exists('issuer_domain', $values) ? $values['issuer_domain'] : null;
        $this->requestedClaimTypes = array_key_exists('requested_claim_types', $values) ? $values['requested_claim_types'] : null;
        $this->nonce = array_key_exists('nonce', $values) ? $values['nonce'] : null;
        $this->issuedAt = array_key_exists('issued_at', $values) ? $values['issued_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
        $this->callback = array_key_exists('callback', $values) ? $values['callback'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'request_id' => $this->requestId,
            'subject_user_id' => $this->subjectUserId,
            'subject_domain' => $this->subjectDomain,
            'issuer_domain' => $this->issuerDomain,
            'requested_claim_types' => $this->requestedClaimTypes,
            'nonce' => $this->nonce,
            'issued_at' => $this->issuedAt,
            'expires_at' => $this->expiresAt,
            'callback' => $this->callback,
        );
    }
}

class SignedSigningRequest
{
    /** @var mixed */
    public $request;

    /** @var mixed */
    public $signatures;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->request = array_key_exists('request', $values) ? $values['request'] : null;
        $this->signatures = array_key_exists('signatures', $values) ? $values['signatures'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'request' => $this->request,
            'signatures' => $this->signatures,
        );
    }
}

class DepositClaimRequest
{
    /** @var mixed */
    public $claim;

    /** @var mixed */
    public $signingRequest;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claim = array_key_exists('claim', $values) ? $values['claim'] : null;
        $this->signingRequest = array_key_exists('signing_request', $values) ? $values['signing_request'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim' => $this->claim,
            'signing_request' => $this->signingRequest,
        );
    }
}

class DepositClaimResponse
{
    /** @var mixed */
    public $stored;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->stored = array_key_exists('stored', $values) ? $values['stored'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'stored' => $this->stored,
        );
    }
}

class IdentityAssertion
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $domain;

    /** @var mixed */
    public $audience;

    /** @var mixed */
    public $nonce;

    /** @var mixed */
    public $issuedAt;

    /** @var mixed */
    public $expiresAt;

    /** @var mixed */
    public $authorizedClaims;

    /** @var mixed */
    public $displayName;

    /** @var mixed */
    public $application;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->domain = array_key_exists('domain', $values) ? $values['domain'] : null;
        $this->audience = array_key_exists('audience', $values) ? $values['audience'] : null;
        $this->nonce = array_key_exists('nonce', $values) ? $values['nonce'] : null;
        $this->issuedAt = array_key_exists('issued_at', $values) ? $values['issued_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
        $this->authorizedClaims = array_key_exists('authorized_claims', $values) ? $values['authorized_claims'] : null;
        $this->displayName = array_key_exists('display_name', $values) ? $values['display_name'] : null;
        $this->application = array_key_exists('application', $values) ? $values['application'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'domain' => $this->domain,
            'audience' => $this->audience,
            'nonce' => $this->nonce,
            'issued_at' => $this->issuedAt,
            'expires_at' => $this->expiresAt,
            'authorized_claims' => $this->authorizedClaims,
            'display_name' => $this->displayName,
            'application' => $this->application,
        );
    }
}

class SignedIdentityAssertion
{
    /** @var mixed */
    public $assertion;

    /** @var mixed */
    public $signingKeyId;

    /** @var mixed */
    public $signature;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->assertion = array_key_exists('assertion', $values) ? $values['assertion'] : null;
        $this->signingKeyId = array_key_exists('signing_key_id', $values) ? $values['signing_key_id'] : null;
        $this->signature = array_key_exists('signature', $values) ? $values['signature'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'assertion' => $this->assertion,
            'signing_key_id' => $this->signingKeyId,
            'signature' => $this->signature,
        );
    }
}

class GetUserInfoRequest
{
    /** @var mixed */
    public $token;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->token = array_key_exists('token', $values) ? $values['token'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'token' => $this->token,
        );
    }
}

class UserInfoRequest
{
    /** @var mixed */
    public $token;

    /** @var mixed */
    public $relyingParty;

    /** @var mixed */
    public $timestamp;

    /** @var mixed */
    public $nonce;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->token = array_key_exists('token', $values) ? $values['token'] : null;
        $this->relyingParty = array_key_exists('relying_party', $values) ? $values['relying_party'] : null;
        $this->timestamp = array_key_exists('timestamp', $values) ? $values['timestamp'] : null;
        $this->nonce = array_key_exists('nonce', $values) ? $values['nonce'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'token' => $this->token,
            'relying_party' => $this->relyingParty,
            'timestamp' => $this->timestamp,
            'nonce' => $this->nonce,
        );
    }
}

class SignedUserInfoRequest
{
    /** @var mixed */
    public $request;

    /** @var mixed */
    public $signingKeyId;

    /** @var mixed */
    public $signature;

    /** @var mixed */
    public $publicKeys;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->request = array_key_exists('request', $values) ? $values['request'] : null;
        $this->signingKeyId = array_key_exists('signing_key_id', $values) ? $values['signing_key_id'] : null;
        $this->signature = array_key_exists('signature', $values) ? $values['signature'] : null;
        $this->publicKeys = array_key_exists('public_keys', $values) ? $values['public_keys'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'request' => $this->request,
            'signing_key_id' => $this->signingKeyId,
            'signature' => $this->signature,
            'public_keys' => $this->publicKeys,
        );
    }
}

class UserInfo
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $domain;

    /** @var mixed */
    public $displayName;

    /** @var mixed */
    public $claims;

    /** @var mixed */
    public $humanEvidence;

    /** @var mixed */
    public $humanRefresh;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->domain = array_key_exists('domain', $values) ? $values['domain'] : null;
        $this->displayName = array_key_exists('display_name', $values) ? $values['display_name'] : null;
        $this->claims = array_key_exists('claims', $values) ? $values['claims'] : null;
        $this->humanEvidence = array_key_exists('human_evidence', $values) ? $values['human_evidence'] : null;
        $this->humanRefresh = array_key_exists('human_refresh', $values) ? $values['human_refresh'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'domain' => $this->domain,
            'display_name' => $this->displayName,
            'claims' => $this->claims,
            'human_evidence' => $this->humanEvidence,
            'human_refresh' => $this->humanRefresh,
        );
    }
}

class RelyingPartyApplication
{
    /** @var mixed */
    public $application;

    /** @var mixed */
    public $displayName;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->application = array_key_exists('application', $values) ? $values['application'] : null;
        $this->displayName = array_key_exists('display_name', $values) ? $values['display_name'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'application' => $this->application,
            'display_name' => $this->displayName,
        );
    }
}

class AuthRequest
{
    /** @var mixed */
    public $relyingParty;

    /** @var mixed */
    public $callbackUrl;

    /** @var mixed */
    public $nonce;

    /** @var mixed */
    public $timestamp;

    /** @var mixed */
    public $signingKeyId;

    /** @var mixed */
    public $requestedClaims;

    /** @var mixed */
    public $authenticationRequirements;

    /** @var mixed */
    public $flowContext;

    /** @var mixed */
    public $relyingPartyClaims;

    /** @var mixed */
    public $application;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->relyingParty = array_key_exists('relying_party', $values) ? $values['relying_party'] : null;
        $this->callbackUrl = array_key_exists('callback_url', $values) ? $values['callback_url'] : null;
        $this->nonce = array_key_exists('nonce', $values) ? $values['nonce'] : null;
        $this->timestamp = array_key_exists('timestamp', $values) ? $values['timestamp'] : null;
        $this->signingKeyId = array_key_exists('signing_key_id', $values) ? $values['signing_key_id'] : null;
        $this->requestedClaims = array_key_exists('requested_claims', $values) ? $values['requested_claims'] : null;
        $this->authenticationRequirements = array_key_exists('authentication_requirements', $values) ? $values['authentication_requirements'] : null;
        $this->flowContext = array_key_exists('flow_context', $values) ? $values['flow_context'] : null;
        $this->relyingPartyClaims = array_key_exists('relying_party_claims', $values) ? $values['relying_party_claims'] : null;
        $this->application = array_key_exists('application', $values) ? $values['application'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'relying_party' => $this->relyingParty,
            'callback_url' => $this->callbackUrl,
            'nonce' => $this->nonce,
            'timestamp' => $this->timestamp,
            'signing_key_id' => $this->signingKeyId,
            'requested_claims' => $this->requestedClaims,
            'authentication_requirements' => $this->authenticationRequirements,
            'flow_context' => $this->flowContext,
            'relying_party_claims' => $this->relyingPartyClaims,
            'application' => $this->application,
        );
    }
}

class SignedAuthRequest
{
    /** @var mixed */
    public $request;

    /** @var mixed */
    public $signingKeyId;

    /** @var mixed */
    public $signature;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->request = array_key_exists('request', $values) ? $values['request'] : null;
        $this->signingKeyId = array_key_exists('signing_key_id', $values) ? $values['signing_key_id'] : null;
        $this->signature = array_key_exists('signature', $values) ? $values['signature'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'request' => $this->request,
            'signing_key_id' => $this->signingKeyId,
            'signature' => $this->signature,
        );
    }
}

class EncryptedToken
{
    /** @var mixed */
    public $kem;

    /** @var mixed */
    public $kemCiphertext;

    /** @var mixed */
    public $ciphertext;

    /** @var mixed */
    public $nonce;

    /** @var mixed */
    public $suite;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->kem = array_key_exists('kem', $values) ? $values['kem'] : null;
        $this->kemCiphertext = array_key_exists('kem_ciphertext', $values) ? $values['kem_ciphertext'] : null;
        $this->ciphertext = array_key_exists('ciphertext', $values) ? $values['ciphertext'] : null;
        $this->nonce = array_key_exists('nonce', $values) ? $values['nonce'] : null;
        $this->suite = array_key_exists('suite', $values) ? $values['suite'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'kem' => $this->kem,
            'kem_ciphertext' => $this->kemCiphertext,
            'ciphertext' => $this->ciphertext,
            'nonce' => $this->nonce,
            'suite' => $this->suite,
        );
    }
}

class AlgorithmSupport
{
    /** @var mixed */
    public $signing;

    /** @var mixed */
    public $encryption;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signing = array_key_exists('signing', $values) ? $values['signing'] : null;
        $this->encryption = array_key_exists('encryption', $values) ? $values['encryption'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signing' => $this->signing,
            'encryption' => $this->encryption,
        );
    }
}

class HandshakeRequest
{
    /** @var mixed */
    public $version;

    /** @var mixed */
    public $algorithms;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->version = array_key_exists('version', $values) ? $values['version'] : null;
        $this->algorithms = array_key_exists('algorithms', $values) ? $values['algorithms'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'version' => $this->version,
            'algorithms' => $this->algorithms,
        );
    }
}

class HandshakeResponse
{
    /** @var mixed */
    public $version;

    /** @var mixed */
    public $algorithms;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->version = array_key_exists('version', $values) ? $values['version'] : null;
        $this->algorithms = array_key_exists('algorithms', $values) ? $values['algorithms'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'version' => $this->version,
            'algorithms' => $this->algorithms,
        );
    }
}

class Relation
{
    /** @var mixed */
    public $id;

    /** @var mixed */
    public $subjectType;

    /** @var mixed */
    public $subjectId;

    /** @var mixed */
    public $relation;

    /** @var mixed */
    public $objectType;

    /** @var mixed */
    public $objectId;

    /** @var mixed */
    public $createdAt;

    /** @var mixed */
    public $removedAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->id = array_key_exists('id', $values) ? $values['id'] : null;
        $this->subjectType = array_key_exists('subject_type', $values) ? $values['subject_type'] : null;
        $this->subjectId = array_key_exists('subject_id', $values) ? $values['subject_id'] : null;
        $this->relation = array_key_exists('relation', $values) ? $values['relation'] : null;
        $this->objectType = array_key_exists('object_type', $values) ? $values['object_type'] : null;
        $this->objectId = array_key_exists('object_id', $values) ? $values['object_id'] : null;
        $this->createdAt = array_key_exists('created_at', $values) ? $values['created_at'] : null;
        $this->removedAt = array_key_exists('removed_at', $values) ? $values['removed_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'id' => $this->id,
            'subject_type' => $this->subjectType,
            'subject_id' => $this->subjectId,
            'relation' => $this->relation,
            'object_type' => $this->objectType,
            'object_id' => $this->objectId,
            'created_at' => $this->createdAt,
            'removed_at' => $this->removedAt,
        );
    }
}

class AdminUser
{
    /** @var mixed */
    public $id;

    /** @var mixed */
    public $username;

    /** @var mixed */
    public $displayName;

    /** @var mixed */
    public $kind;

    /** @var mixed */
    public $applicationId;

    /** @var mixed */
    public $isActive;

    /** @var mixed */
    public $createdAt;

    /** @var mixed */
    public $updatedAt;

    /** @var mixed */
    public $purgedAt;

    /** @var mixed */
    public $purgeReason;

    /** @var mixed */
    public $passwordLocked;

    /** @var mixed */
    public $isAdminAccount;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->id = array_key_exists('id', $values) ? $values['id'] : null;
        $this->username = array_key_exists('username', $values) ? $values['username'] : null;
        $this->displayName = array_key_exists('display_name', $values) ? $values['display_name'] : null;
        $this->kind = array_key_exists('kind', $values) ? $values['kind'] : null;
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
        $this->isActive = array_key_exists('is_active', $values) ? $values['is_active'] : null;
        $this->createdAt = array_key_exists('created_at', $values) ? $values['created_at'] : null;
        $this->updatedAt = array_key_exists('updated_at', $values) ? $values['updated_at'] : null;
        $this->purgedAt = array_key_exists('purged_at', $values) ? $values['purged_at'] : null;
        $this->purgeReason = array_key_exists('purge_reason', $values) ? $values['purge_reason'] : null;
        $this->passwordLocked = array_key_exists('password_locked', $values) ? $values['password_locked'] : null;
        $this->isAdminAccount = array_key_exists('is_admin_account', $values) ? $values['is_admin_account'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'id' => $this->id,
            'username' => $this->username,
            'display_name' => $this->displayName,
            'kind' => $this->kind,
            'application_id' => $this->applicationId,
            'is_active' => $this->isActive,
            'created_at' => $this->createdAt,
            'updated_at' => $this->updatedAt,
            'purged_at' => $this->purgedAt,
            'purge_reason' => $this->purgeReason,
            'password_locked' => $this->passwordLocked,
            'is_admin_account' => $this->isAdminAccount,
        );
    }
}

class ListUsersRequest
{
    /** @var mixed */
    public $offset;

    /** @var mixed */
    public $limit;

    /** @var mixed */
    public $includePurged;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->offset = array_key_exists('offset', $values) ? $values['offset'] : null;
        $this->limit = array_key_exists('limit', $values) ? $values['limit'] : null;
        $this->includePurged = array_key_exists('include_purged', $values) ? $values['include_purged'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'offset' => $this->offset,
            'limit' => $this->limit,
            'include_purged' => $this->includePurged,
        );
    }
}

class ListUsersResponse
{
    /** @var mixed */
    public $users;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->users = array_key_exists('users', $values) ? $values['users'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'users' => $this->users,
        );
    }
}

class GetUserRequest
{
    /** @var mixed */
    public $userId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
        );
    }
}

class GetUserResponse
{
    /** @var mixed */
    public $user;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->user = array_key_exists('user', $values) ? $values['user'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user' => $this->user,
        );
    }
}

class UserAuthenticationActivity
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $lastAuthenticatedAt;

    /** @var mixed */
    public $lastSeenAt;

    /** @var mixed */
    public $successfulAuthenticationCount;

    /** @var mixed */
    public $activeBrowserSessionCount;

    /** @var mixed */
    public $lastAuthenticationMethods;

    /** @var mixed */
    public $lastInteractiveAuthenticatedAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->lastAuthenticatedAt = array_key_exists('last_authenticated_at', $values) ? $values['last_authenticated_at'] : null;
        $this->lastSeenAt = array_key_exists('last_seen_at', $values) ? $values['last_seen_at'] : null;
        $this->successfulAuthenticationCount = array_key_exists('successful_authentication_count', $values) ? $values['successful_authentication_count'] : null;
        $this->activeBrowserSessionCount = array_key_exists('active_browser_session_count', $values) ? $values['active_browser_session_count'] : null;
        $this->lastAuthenticationMethods = array_key_exists('last_authentication_methods', $values) ? $values['last_authentication_methods'] : null;
        $this->lastInteractiveAuthenticatedAt = array_key_exists('last_interactive_authenticated_at', $values) ? $values['last_interactive_authenticated_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'last_authenticated_at' => $this->lastAuthenticatedAt,
            'last_seen_at' => $this->lastSeenAt,
            'successful_authentication_count' => $this->successfulAuthenticationCount,
            'active_browser_session_count' => $this->activeBrowserSessionCount,
            'last_authentication_methods' => $this->lastAuthenticationMethods,
            'last_interactive_authenticated_at' => $this->lastInteractiveAuthenticatedAt,
        );
    }
}

class GetUserAuthenticationActivityRequest
{
    /** @var mixed */
    public $userId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
        );
    }
}

class GetUserAuthenticationActivityResponse
{
    /** @var mixed */
    public $activity;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->activity = array_key_exists('activity', $values) ? $values['activity'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'activity' => $this->activity,
        );
    }
}

class CreateUserRequest
{
    /** @var mixed */
    public $username;

    /** @var mixed */
    public $displayName;

    /** @var mixed */
    public $password;

    /** @var mixed */
    public $applicationId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->username = array_key_exists('username', $values) ? $values['username'] : null;
        $this->displayName = array_key_exists('display_name', $values) ? $values['display_name'] : null;
        $this->password = array_key_exists('password', $values) ? $values['password'] : null;
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'username' => $this->username,
            'display_name' => $this->displayName,
            'password' => $this->password,
            'application_id' => $this->applicationId,
        );
    }
}

class CreateUserResponse
{
    /** @var mixed */
    public $user;

    /** @var mixed */
    public $apiKey;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->user = array_key_exists('user', $values) ? $values['user'] : null;
        $this->apiKey = array_key_exists('api_key', $values) ? $values['api_key'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user' => $this->user,
            'api_key' => $this->apiKey,
        );
    }
}

class RenameUserRequest
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $username;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->username = array_key_exists('username', $values) ? $values['username'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'username' => $this->username,
        );
    }
}

class RenameUserResponse
{
    /** @var mixed */
    public $user;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->user = array_key_exists('user', $values) ? $values['user'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user' => $this->user,
        );
    }
}

class SetApplicationIdRequest
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $applicationId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'application_id' => $this->applicationId,
        );
    }
}

class SetApplicationIdResponse
{
    /** @var mixed */
    public $user;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->user = array_key_exists('user', $values) ? $values['user'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user' => $this->user,
        );
    }
}

class ApiKeyInfo
{
    /** @var mixed */
    public $keyId;

    /** @var mixed */
    public $name;

    /** @var mixed */
    public $hint;

    /** @var mixed */
    public $createdAt;

    /** @var mixed */
    public $lastUsedAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->keyId = array_key_exists('key_id', $values) ? $values['key_id'] : null;
        $this->name = array_key_exists('name', $values) ? $values['name'] : null;
        $this->hint = array_key_exists('hint', $values) ? $values['hint'] : null;
        $this->createdAt = array_key_exists('created_at', $values) ? $values['created_at'] : null;
        $this->lastUsedAt = array_key_exists('last_used_at', $values) ? $values['last_used_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'key_id' => $this->keyId,
            'name' => $this->name,
            'hint' => $this->hint,
            'created_at' => $this->createdAt,
            'last_used_at' => $this->lastUsedAt,
        );
    }
}

class CreateApiKeyRequest
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $name;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->name = array_key_exists('name', $values) ? $values['name'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'name' => $this->name,
        );
    }
}

class CreateApiKeyResponse
{
    /** @var mixed */
    public $key;

    /** @var mixed */
    public $apiKey;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->key = array_key_exists('key', $values) ? $values['key'] : null;
        $this->apiKey = array_key_exists('api_key', $values) ? $values['api_key'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'key' => $this->key,
            'api_key' => $this->apiKey,
        );
    }
}

class ListApiKeysRequest
{
    /** @var mixed */
    public $userId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
        );
    }
}

class ListApiKeysResponse
{
    /** @var mixed */
    public $keys;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->keys = array_key_exists('keys', $values) ? $values['keys'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'keys' => $this->keys,
        );
    }
}

class RevokeApiKeyRequest
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $keyId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->keyId = array_key_exists('key_id', $values) ? $values['key_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'key_id' => $this->keyId,
        );
    }
}

class RevokeApiKeyResponse
{
    /** @var mixed */
    public $revoked;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->revoked = array_key_exists('revoked', $values) ? $values['revoked'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'revoked' => $this->revoked,
        );
    }
}

class AccountLimits
{
    /** @var mixed */
    public $maxApiKeys;

    /** @var mixed */
    public $maxDistinctUsers;

    /** @var mixed */
    public $distinctUserWindowDays;

    /** @var mixed */
    public $requestsPerMinute;

    /** @var mixed */
    public $requestBurst;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->maxApiKeys = array_key_exists('max_api_keys', $values) ? $values['max_api_keys'] : null;
        $this->maxDistinctUsers = array_key_exists('max_distinct_users', $values) ? $values['max_distinct_users'] : null;
        $this->distinctUserWindowDays = array_key_exists('distinct_user_window_days', $values) ? $values['distinct_user_window_days'] : null;
        $this->requestsPerMinute = array_key_exists('requests_per_minute', $values) ? $values['requests_per_minute'] : null;
        $this->requestBurst = array_key_exists('request_burst', $values) ? $values['request_burst'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'max_api_keys' => $this->maxApiKeys,
            'max_distinct_users' => $this->maxDistinctUsers,
            'distinct_user_window_days' => $this->distinctUserWindowDays,
            'requests_per_minute' => $this->requestsPerMinute,
            'request_burst' => $this->requestBurst,
        );
    }
}

class GetAccountLimitsRequest
{
    /** @var mixed */
    public $userId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
        );
    }
}

class GetAccountLimitsResponse
{
    /** @var mixed */
    public $limits;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->limits = array_key_exists('limits', $values) ? $values['limits'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'limits' => $this->limits,
        );
    }
}

class SetAccountLimitsRequest
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $limits;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->limits = array_key_exists('limits', $values) ? $values['limits'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'limits' => $this->limits,
        );
    }
}

class SetAccountLimitsResponse
{
    /** @var mixed */
    public $limits;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->limits = array_key_exists('limits', $values) ? $values['limits'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'limits' => $this->limits,
        );
    }
}

class RpUsageDay
{
    /** @var mixed */
    public $day;

    /** @var mixed */
    public $operation;

    /** @var mixed */
    public $succeeded;

    /** @var mixed */
    public $failed;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->day = array_key_exists('day', $values) ? $values['day'] : null;
        $this->operation = array_key_exists('operation', $values) ? $values['operation'] : null;
        $this->succeeded = array_key_exists('succeeded', $values) ? $values['succeeded'] : null;
        $this->failed = array_key_exists('failed', $values) ? $values['failed'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'day' => $this->day,
            'operation' => $this->operation,
            'succeeded' => $this->succeeded,
            'failed' => $this->failed,
        );
    }
}

class GetApplicationUsageRequest
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $firstDay;

    /** @var mixed */
    public $lastDay;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->firstDay = array_key_exists('first_day', $values) ? $values['first_day'] : null;
        $this->lastDay = array_key_exists('last_day', $values) ? $values['last_day'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'first_day' => $this->firstDay,
            'last_day' => $this->lastDay,
        );
    }
}

class GetApplicationUsageResponse
{
    /** @var mixed */
    public $distinctUsers;

    /** @var mixed */
    public $distinctUserWindowDays;

    /** @var mixed */
    public $maxDistinctUsers;

    /** @var mixed */
    public $days;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->distinctUsers = array_key_exists('distinct_users', $values) ? $values['distinct_users'] : null;
        $this->distinctUserWindowDays = array_key_exists('distinct_user_window_days', $values) ? $values['distinct_user_window_days'] : null;
        $this->maxDistinctUsers = array_key_exists('max_distinct_users', $values) ? $values['max_distinct_users'] : null;
        $this->days = array_key_exists('days', $values) ? $values['days'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'distinct_users' => $this->distinctUsers,
            'distinct_user_window_days' => $this->distinctUserWindowDays,
            'max_distinct_users' => $this->maxDistinctUsers,
            'days' => $this->days,
        );
    }
}

class UpdateUserRequest
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $displayName;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->displayName = array_key_exists('display_name', $values) ? $values['display_name'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'display_name' => $this->displayName,
        );
    }
}

class UpdateUserResponse
{
    /** @var mixed */
    public $user;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->user = array_key_exists('user', $values) ? $values['user'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user' => $this->user,
        );
    }
}

class DeactivateUserRequest
{
    /** @var mixed */
    public $userId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
        );
    }
}

class DeactivateUserResponse
{
    /** @var mixed */
    public $user;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->user = array_key_exists('user', $values) ? $values['user'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user' => $this->user,
        );
    }
}

class ActivateUserRequest
{
    /** @var mixed */
    public $userId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
        );
    }
}

class ActivateUserResponse
{
    /** @var mixed */
    public $user;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->user = array_key_exists('user', $values) ? $values['user'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user' => $this->user,
        );
    }
}

class PurgeUserRequest
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $reason;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->reason = array_key_exists('reason', $values) ? $values['reason'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'reason' => $this->reason,
        );
    }
}

class PurgeUserResponse
{
    /** @var mixed */
    public $user;

    /** @var mixed */
    public $credentialsRevoked;

    /** @var mixed */
    public $keysRevoked;

    /** @var mixed */
    public $claimsRevoked;

    /** @var mixed */
    public $relationsRemoved;

    /** @var mixed */
    public $profilesDeleted;

    /** @var mixed */
    public $consentGrantsDeleted;

    /** @var mixed */
    public $releasePrefsDeleted;

    /** @var mixed */
    public $emailVerificationsDeleted;

    /** @var mixed */
    public $reviewsResolved;

    /** @var mixed */
    public $localRpClaimTicketsDeleted;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->user = array_key_exists('user', $values) ? $values['user'] : null;
        $this->credentialsRevoked = array_key_exists('credentials_revoked', $values) ? $values['credentials_revoked'] : null;
        $this->keysRevoked = array_key_exists('keys_revoked', $values) ? $values['keys_revoked'] : null;
        $this->claimsRevoked = array_key_exists('claims_revoked', $values) ? $values['claims_revoked'] : null;
        $this->relationsRemoved = array_key_exists('relations_removed', $values) ? $values['relations_removed'] : null;
        $this->profilesDeleted = array_key_exists('profiles_deleted', $values) ? $values['profiles_deleted'] : null;
        $this->consentGrantsDeleted = array_key_exists('consent_grants_deleted', $values) ? $values['consent_grants_deleted'] : null;
        $this->releasePrefsDeleted = array_key_exists('release_prefs_deleted', $values) ? $values['release_prefs_deleted'] : null;
        $this->emailVerificationsDeleted = array_key_exists('email_verifications_deleted', $values) ? $values['email_verifications_deleted'] : null;
        $this->reviewsResolved = array_key_exists('reviews_resolved', $values) ? $values['reviews_resolved'] : null;
        $this->localRpClaimTicketsDeleted = array_key_exists('local_rp_claim_tickets_deleted', $values) ? $values['local_rp_claim_tickets_deleted'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user' => $this->user,
            'credentials_revoked' => $this->credentialsRevoked,
            'keys_revoked' => $this->keysRevoked,
            'claims_revoked' => $this->claimsRevoked,
            'relations_removed' => $this->relationsRemoved,
            'profiles_deleted' => $this->profilesDeleted,
            'consent_grants_deleted' => $this->consentGrantsDeleted,
            'release_prefs_deleted' => $this->releasePrefsDeleted,
            'email_verifications_deleted' => $this->emailVerificationsDeleted,
            'reviews_resolved' => $this->reviewsResolved,
            'local_rp_claim_tickets_deleted' => $this->localRpClaimTicketsDeleted,
        );
    }
}

class RevokeDomainKeyRequest
{
    /** @var mixed */
    public $keyId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->keyId = array_key_exists('key_id', $values) ? $values['key_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'key_id' => $this->keyId,
        );
    }
}

class RevokeDomainKeyResponse
{
    /** @var mixed */
    public $revokedKey;

    /** @var mixed */
    public $certificateIssued;

    /** @var mixed */
    public $dnsRemovalReminder;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->revokedKey = array_key_exists('revoked_key', $values) ? $values['revoked_key'] : null;
        $this->certificateIssued = array_key_exists('certificate_issued', $values) ? $values['certificate_issued'] : null;
        $this->dnsRemovalReminder = array_key_exists('dns_removal_reminder', $values) ? $values['dns_removal_reminder'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'revoked_key' => $this->revokedKey,
            'certificate_issued' => $this->certificateIssued,
            'dns_removal_reminder' => $this->dnsRemovalReminder,
        );
    }
}

class ResetPasswordRequest
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $newPassword;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->newPassword = array_key_exists('new_password', $values) ? $values['new_password'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'new_password' => $this->newPassword,
        );
    }
}

class ResetPasswordResponse
{
    /** @var mixed */
    public $success;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->success = array_key_exists('success', $values) ? $values['success'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'success' => $this->success,
        );
    }
}

class AuthenticateRequest
{
    /** @var mixed */
    public $username;

    /** @var mixed */
    public $password;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->username = array_key_exists('username', $values) ? $values['username'] : null;
        $this->password = array_key_exists('password', $values) ? $values['password'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'username' => $this->username,
            'password' => $this->password,
        );
    }
}

class AuthenticateResponse
{
    /** @var mixed */
    public $user;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->user = array_key_exists('user', $values) ? $values['user'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user' => $this->user,
        );
    }
}

class RemoveCredentialRequest
{
    /** @var mixed */
    public $credentialId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->credentialId = array_key_exists('credential_id', $values) ? $values['credential_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'credential_id' => $this->credentialId,
        );
    }
}

class RemoveCredentialResponse
{
    /** @var mixed */
    public $success;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->success = array_key_exists('success', $values) ? $values['success'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'success' => $this->success,
        );
    }
}

class SetClaimRequest
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $claimValue;

    /** @var mixed */
    public $expiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->claimValue = array_key_exists('claim_value', $values) ? $values['claim_value'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'claim_type' => $this->claimType,
            'claim_value' => $this->claimValue,
            'expires_at' => $this->expiresAt,
        );
    }
}

class SetClaimResponse
{
    /** @var mixed */
    public $claim;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claim = array_key_exists('claim', $values) ? $values['claim'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim' => $this->claim,
        );
    }
}

class RemoveClaimRequest
{
    /** @var mixed */
    public $claimId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimId = array_key_exists('claim_id', $values) ? $values['claim_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_id' => $this->claimId,
        );
    }
}

class RemoveClaimResponse
{
    /** @var mixed */
    public $success;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->success = array_key_exists('success', $values) ? $values['success'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'success' => $this->success,
        );
    }
}

class ListUserClaimsRequest
{
    /** @var mixed */
    public $userId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
        );
    }
}

class ListUserClaimsResponse
{
    /** @var mixed */
    public $claimTypes;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimTypes = array_key_exists('claim_types', $values) ? $values['claim_types'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_types' => $this->claimTypes,
        );
    }
}

class AdminUserClaimsRequest
{
    /** @var mixed */
    public $userId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
        );
    }
}

class AdminUserClaimsResponse
{
    /** @var mixed */
    public $claims;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claims = array_key_exists('claims', $values) ? $values['claims'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claims' => $this->claims,
        );
    }
}

class SetUserClaimRequest
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $claimValue;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->claimValue = array_key_exists('claim_value', $values) ? $values['claim_value'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'claim_type' => $this->claimType,
            'claim_value' => $this->claimValue,
        );
    }
}

class SetUserClaimResponse
{
    /** @var mixed */
    public $outcome;

    /** @var mixed */
    public $claim;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->outcome = array_key_exists('outcome', $values) ? $values['outcome'] : null;
        $this->claim = array_key_exists('claim', $values) ? $values['claim'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'outcome' => $this->outcome,
            'claim' => $this->claim,
        );
    }
}

class SettableClaimPolicy
{
    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $label;

    /** @var mixed */
    public $description;

    /** @var mixed */
    public $datatype;

    /** @var mixed */
    public $maxBytes;

    /** @var mixed */
    public $setRule;

    /** @var mixed */
    public $requiresApproval;

    /** @var mixed */
    public $signingRule;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->label = array_key_exists('label', $values) ? $values['label'] : null;
        $this->description = array_key_exists('description', $values) ? $values['description'] : null;
        $this->datatype = array_key_exists('datatype', $values) ? $values['datatype'] : null;
        $this->maxBytes = array_key_exists('max_bytes', $values) ? $values['max_bytes'] : null;
        $this->setRule = array_key_exists('set_rule', $values) ? $values['set_rule'] : null;
        $this->requiresApproval = array_key_exists('requires_approval', $values) ? $values['requires_approval'] : null;
        $this->signingRule = array_key_exists('signing_rule', $values) ? $values['signing_rule'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
            'label' => $this->label,
            'description' => $this->description,
            'datatype' => $this->datatype,
            'max_bytes' => $this->maxBytes,
            'set_rule' => $this->setRule,
            'requires_approval' => $this->requiresApproval,
            'signing_rule' => $this->signingRule,
        );
    }
}

class ListSettablePoliciesResponse
{
    /** @var mixed */
    public $policies;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->policies = array_key_exists('policies', $values) ? $values['policies'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'policies' => $this->policies,
        );
    }
}

class ClaimTypePolicy
{
    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $label;

    /** @var mixed */
    public $description;

    /** @var mixed */
    public $valueType;

    /** @var mixed */
    public $maxBytes;

    /** @var mixed */
    public $setRule;

    /** @var mixed */
    public $signingRule;

    /** @var mixed */
    public $requiresApproval;

    /** @var mixed */
    public $userSettable;

    /** @var mixed */
    public $defaultAutoSign;

    /** @var mixed */
    public $suggested;

    /** @var mixed */
    public $uniqueValue;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->label = array_key_exists('label', $values) ? $values['label'] : null;
        $this->description = array_key_exists('description', $values) ? $values['description'] : null;
        $this->valueType = array_key_exists('value_type', $values) ? $values['value_type'] : null;
        $this->maxBytes = array_key_exists('max_bytes', $values) ? $values['max_bytes'] : null;
        $this->setRule = array_key_exists('set_rule', $values) ? $values['set_rule'] : null;
        $this->signingRule = array_key_exists('signing_rule', $values) ? $values['signing_rule'] : null;
        $this->requiresApproval = array_key_exists('requires_approval', $values) ? $values['requires_approval'] : null;
        $this->userSettable = array_key_exists('user_settable', $values) ? $values['user_settable'] : null;
        $this->defaultAutoSign = array_key_exists('default_auto_sign', $values) ? $values['default_auto_sign'] : null;
        $this->suggested = array_key_exists('suggested', $values) ? $values['suggested'] : null;
        $this->uniqueValue = array_key_exists('unique_value', $values) ? $values['unique_value'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
            'label' => $this->label,
            'description' => $this->description,
            'value_type' => $this->valueType,
            'max_bytes' => $this->maxBytes,
            'set_rule' => $this->setRule,
            'signing_rule' => $this->signingRule,
            'requires_approval' => $this->requiresApproval,
            'user_settable' => $this->userSettable,
            'default_auto_sign' => $this->defaultAutoSign,
            'suggested' => $this->suggested,
            'unique_value' => $this->uniqueValue,
        );
    }
}

class ListClaimTypesResponse
{
    /** @var mixed */
    public $claimTypes;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimTypes = array_key_exists('claim_types', $values) ? $values['claim_types'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_types' => $this->claimTypes,
        );
    }
}

class SetClaimTypeRequest
{
    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $label;

    /** @var mixed */
    public $description;

    /** @var mixed */
    public $valueType;

    /** @var mixed */
    public $maxBytes;

    /** @var mixed */
    public $setRule;

    /** @var mixed */
    public $signingRule;

    /** @var mixed */
    public $userSettable;

    /** @var mixed */
    public $defaultAutoSign;

    /** @var mixed */
    public $requiresApproval;

    /** @var mixed */
    public $suggested;

    /** @var mixed */
    public $uniqueValue;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->label = array_key_exists('label', $values) ? $values['label'] : null;
        $this->description = array_key_exists('description', $values) ? $values['description'] : null;
        $this->valueType = array_key_exists('value_type', $values) ? $values['value_type'] : null;
        $this->maxBytes = array_key_exists('max_bytes', $values) ? $values['max_bytes'] : null;
        $this->setRule = array_key_exists('set_rule', $values) ? $values['set_rule'] : null;
        $this->signingRule = array_key_exists('signing_rule', $values) ? $values['signing_rule'] : null;
        $this->userSettable = array_key_exists('user_settable', $values) ? $values['user_settable'] : null;
        $this->defaultAutoSign = array_key_exists('default_auto_sign', $values) ? $values['default_auto_sign'] : null;
        $this->requiresApproval = array_key_exists('requires_approval', $values) ? $values['requires_approval'] : null;
        $this->suggested = array_key_exists('suggested', $values) ? $values['suggested'] : null;
        $this->uniqueValue = array_key_exists('unique_value', $values) ? $values['unique_value'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
            'label' => $this->label,
            'description' => $this->description,
            'value_type' => $this->valueType,
            'max_bytes' => $this->maxBytes,
            'set_rule' => $this->setRule,
            'signing_rule' => $this->signingRule,
            'user_settable' => $this->userSettable,
            'default_auto_sign' => $this->defaultAutoSign,
            'requires_approval' => $this->requiresApproval,
            'suggested' => $this->suggested,
            'unique_value' => $this->uniqueValue,
        );
    }
}

class SetClaimTypeResponse
{
    /** @var mixed */
    public $claimType;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
        );
    }
}

class RemoveClaimTypeRequest
{
    /** @var mixed */
    public $claimType;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
        );
    }
}

class RemoveClaimTypeResponse
{
    /** @var mixed */
    public $success;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->success = array_key_exists('success', $values) ? $values['success'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'success' => $this->success,
        );
    }
}

class ClaimTypeLabel
{
    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $locale;

    /** @var mixed */
    public $label;

    /** @var mixed */
    public $description;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->locale = array_key_exists('locale', $values) ? $values['locale'] : null;
        $this->label = array_key_exists('label', $values) ? $values['label'] : null;
        $this->description = array_key_exists('description', $values) ? $values['description'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
            'locale' => $this->locale,
            'label' => $this->label,
            'description' => $this->description,
        );
    }
}

class SetClaimTypeLabelRequest
{
    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $locale;

    /** @var mixed */
    public $label;

    /** @var mixed */
    public $description;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->locale = array_key_exists('locale', $values) ? $values['locale'] : null;
        $this->label = array_key_exists('label', $values) ? $values['label'] : null;
        $this->description = array_key_exists('description', $values) ? $values['description'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
            'locale' => $this->locale,
            'label' => $this->label,
            'description' => $this->description,
        );
    }
}

class SetClaimTypeLabelResponse
{
    /** @var mixed */
    public $label;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->label = array_key_exists('label', $values) ? $values['label'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'label' => $this->label,
        );
    }
}

class ListClaimTypeLabelsResponse
{
    /** @var mixed */
    public $labels;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->labels = array_key_exists('labels', $values) ? $values['labels'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'labels' => $this->labels,
        );
    }
}

class RemoveClaimTypeLabelRequest
{
    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $locale;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->locale = array_key_exists('locale', $values) ? $values['locale'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
            'locale' => $this->locale,
        );
    }
}

class RemoveClaimTypeLabelResponse
{
    /** @var mixed */
    public $success;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->success = array_key_exists('success', $values) ? $values['success'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'success' => $this->success,
        );
    }
}

class TrustedIssuer
{
    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $issuerDomain;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->issuerDomain = array_key_exists('issuer_domain', $values) ? $values['issuer_domain'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
            'issuer_domain' => $this->issuerDomain,
        );
    }
}

class ListTrustedIssuersResponse
{
    /** @var mixed */
    public $trustedIssuers;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->trustedIssuers = array_key_exists('trusted_issuers', $values) ? $values['trusted_issuers'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'trusted_issuers' => $this->trustedIssuers,
        );
    }
}

class AddTrustedIssuerRequest
{
    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $issuerDomain;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->issuerDomain = array_key_exists('issuer_domain', $values) ? $values['issuer_domain'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
            'issuer_domain' => $this->issuerDomain,
        );
    }
}

class AddTrustedIssuerResponse
{
    /** @var mixed */
    public $trustedIssuer;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->trustedIssuer = array_key_exists('trusted_issuer', $values) ? $values['trusted_issuer'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'trusted_issuer' => $this->trustedIssuer,
        );
    }
}

class RemoveTrustedIssuerRequest
{
    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $issuerDomain;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->issuerDomain = array_key_exists('issuer_domain', $values) ? $values['issuer_domain'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
            'issuer_domain' => $this->issuerDomain,
        );
    }
}

class RemoveTrustedIssuerResponse
{
    /** @var mixed */
    public $success;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->success = array_key_exists('success', $values) ? $values['success'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'success' => $this->success,
        );
    }
}

class ReleaseRule
{
    /** @var mixed */
    public $audience;

    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $disposition;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->audience = array_key_exists('audience', $values) ? $values['audience'] : null;
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->disposition = array_key_exists('disposition', $values) ? $values['disposition'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'audience' => $this->audience,
            'claim_type' => $this->claimType,
            'disposition' => $this->disposition,
        );
    }
}

class ListReleaseRulesResponse
{
    /** @var mixed */
    public $releaseRules;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->releaseRules = array_key_exists('release_rules', $values) ? $values['release_rules'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'release_rules' => $this->releaseRules,
        );
    }
}

class SetReleaseRuleRequest
{
    /** @var mixed */
    public $audience;

    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $disposition;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->audience = array_key_exists('audience', $values) ? $values['audience'] : null;
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->disposition = array_key_exists('disposition', $values) ? $values['disposition'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'audience' => $this->audience,
            'claim_type' => $this->claimType,
            'disposition' => $this->disposition,
        );
    }
}

class SetReleaseRuleResponse
{
    /** @var mixed */
    public $releaseRule;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->releaseRule = array_key_exists('release_rule', $values) ? $values['release_rule'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'release_rule' => $this->releaseRule,
        );
    }
}

class RemoveReleaseRuleRequest
{
    /** @var mixed */
    public $audience;

    /** @var mixed */
    public $claimType;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->audience = array_key_exists('audience', $values) ? $values['audience'] : null;
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'audience' => $this->audience,
            'claim_type' => $this->claimType,
        );
    }
}

class RemoveReleaseRuleResponse
{
    /** @var mixed */
    public $success;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->success = array_key_exists('success', $values) ? $values['success'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'success' => $this->success,
        );
    }
}

class ClaimApproval
{
    /** @var mixed */
    public $id;

    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $claimValue;

    /** @var mixed */
    public $status;

    /** @var mixed */
    public $resolvedBy;

    /** @var mixed */
    public $resolvedAt;

    /** @var mixed */
    public $createdAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->id = array_key_exists('id', $values) ? $values['id'] : null;
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->claimValue = array_key_exists('claim_value', $values) ? $values['claim_value'] : null;
        $this->status = array_key_exists('status', $values) ? $values['status'] : null;
        $this->resolvedBy = array_key_exists('resolved_by', $values) ? $values['resolved_by'] : null;
        $this->resolvedAt = array_key_exists('resolved_at', $values) ? $values['resolved_at'] : null;
        $this->createdAt = array_key_exists('created_at', $values) ? $values['created_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'id' => $this->id,
            'user_id' => $this->userId,
            'claim_type' => $this->claimType,
            'claim_value' => $this->claimValue,
            'status' => $this->status,
            'resolved_by' => $this->resolvedBy,
            'resolved_at' => $this->resolvedAt,
            'created_at' => $this->createdAt,
        );
    }
}

class ListPendingClaimApprovalsResponse
{
    /** @var mixed */
    public $approvals;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->approvals = array_key_exists('approvals', $values) ? $values['approvals'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'approvals' => $this->approvals,
        );
    }
}

class ApproveClaimRequest
{
    /** @var mixed */
    public $approvalId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->approvalId = array_key_exists('approval_id', $values) ? $values['approval_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'approval_id' => $this->approvalId,
        );
    }
}

class ApproveClaimResponse
{
    /** @var mixed */
    public $success;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->success = array_key_exists('success', $values) ? $values['success'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'success' => $this->success,
        );
    }
}

class RejectClaimRequest
{
    /** @var mixed */
    public $approvalId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->approvalId = array_key_exists('approval_id', $values) ? $values['approval_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'approval_id' => $this->approvalId,
        );
    }
}

class RejectClaimResponse
{
    /** @var mixed */
    public $success;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->success = array_key_exists('success', $values) ? $values['success'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'success' => $this->success,
        );
    }
}

class AdminIssueAttestationRequest
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $claimValue;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->claimValue = array_key_exists('claim_value', $values) ? $values['claim_value'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'claim_type' => $this->claimType,
            'claim_value' => $this->claimValue,
        );
    }
}

class AdminIssueAttestationResponse
{
    /** @var mixed */
    public $claim;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claim = array_key_exists('claim', $values) ? $values['claim'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim' => $this->claim,
        );
    }
}

class GrantRelationRequest
{
    /** @var mixed */
    public $subjectType;

    /** @var mixed */
    public $subjectId;

    /** @var mixed */
    public $relation;

    /** @var mixed */
    public $objectType;

    /** @var mixed */
    public $objectId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectType = array_key_exists('subject_type', $values) ? $values['subject_type'] : null;
        $this->subjectId = array_key_exists('subject_id', $values) ? $values['subject_id'] : null;
        $this->relation = array_key_exists('relation', $values) ? $values['relation'] : null;
        $this->objectType = array_key_exists('object_type', $values) ? $values['object_type'] : null;
        $this->objectId = array_key_exists('object_id', $values) ? $values['object_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_type' => $this->subjectType,
            'subject_id' => $this->subjectId,
            'relation' => $this->relation,
            'object_type' => $this->objectType,
            'object_id' => $this->objectId,
        );
    }
}

class GrantRelationResponse
{
    /** @var mixed */
    public $relation;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->relation = array_key_exists('relation', $values) ? $values['relation'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'relation' => $this->relation,
        );
    }
}

class RemoveRelationRequest
{
    /** @var mixed */
    public $relationId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->relationId = array_key_exists('relation_id', $values) ? $values['relation_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'relation_id' => $this->relationId,
        );
    }
}

class RemoveRelationResponse
{
    /** @var mixed */
    public $success;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->success = array_key_exists('success', $values) ? $values['success'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'success' => $this->success,
        );
    }
}

class ListRelationsRequest
{
    /** @var mixed */
    public $subjectType;

    /** @var mixed */
    public $subjectId;

    /** @var mixed */
    public $objectType;

    /** @var mixed */
    public $objectId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectType = array_key_exists('subject_type', $values) ? $values['subject_type'] : null;
        $this->subjectId = array_key_exists('subject_id', $values) ? $values['subject_id'] : null;
        $this->objectType = array_key_exists('object_type', $values) ? $values['object_type'] : null;
        $this->objectId = array_key_exists('object_id', $values) ? $values['object_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_type' => $this->subjectType,
            'subject_id' => $this->subjectId,
            'object_type' => $this->objectType,
            'object_id' => $this->objectId,
        );
    }
}

class ListRelationsResponse
{
    /** @var mixed */
    public $relations;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->relations = array_key_exists('relations', $values) ? $values['relations'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'relations' => $this->relations,
        );
    }
}

class CheckPermissionRequest
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $relation;

    /** @var mixed */
    public $objectType;

    /** @var mixed */
    public $objectId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->relation = array_key_exists('relation', $values) ? $values['relation'] : null;
        $this->objectType = array_key_exists('object_type', $values) ? $values['object_type'] : null;
        $this->objectId = array_key_exists('object_id', $values) ? $values['object_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'relation' => $this->relation,
            'object_type' => $this->objectType,
            'object_id' => $this->objectId,
        );
    }
}

class CheckPermissionResponse
{
    /** @var mixed */
    public $allowed;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->allowed = array_key_exists('allowed', $values) ? $values['allowed'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'allowed' => $this->allowed,
        );
    }
}

class ChangePasswordRequest
{
    /** @var mixed */
    public $currentPassword;

    /** @var mixed */
    public $newPassword;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->currentPassword = array_key_exists('current_password', $values) ? $values['current_password'] : null;
        $this->newPassword = array_key_exists('new_password', $values) ? $values['new_password'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'current_password' => $this->currentPassword,
            'new_password' => $this->newPassword,
        );
    }
}

class ChangePasswordResponse
{
    /** @var mixed */
    public $success;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->success = array_key_exists('success', $values) ? $values['success'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'success' => $this->success,
        );
    }
}

class GetMyInfoResponse
{
    /** @var mixed */
    public $user;

    /** @var mixed */
    public $relations;

    /** @var mixed */
    public $claims;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->user = array_key_exists('user', $values) ? $values['user'] : null;
        $this->relations = array_key_exists('relations', $values) ? $values['relations'] : null;
        $this->claims = array_key_exists('claims', $values) ? $values['claims'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user' => $this->user,
            'relations' => $this->relations,
            'claims' => $this->claims,
        );
    }
}

class SetMyClaimRequest
{
    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $claimValue;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->claimValue = array_key_exists('claim_value', $values) ? $values['claim_value'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
            'claim_value' => $this->claimValue,
        );
    }
}

class SetMyClaimResponse
{
    /** @var mixed */
    public $outcome;

    /** @var mixed */
    public $claim;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->outcome = array_key_exists('outcome', $values) ? $values['outcome'] : null;
        $this->claim = array_key_exists('claim', $values) ? $values['claim'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'outcome' => $this->outcome,
            'claim' => $this->claim,
        );
    }
}

class RemoveMyClaimRequest
{
    /** @var mixed */
    public $claimId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimId = array_key_exists('claim_id', $values) ? $values['claim_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_id' => $this->claimId,
        );
    }
}

class RemoveMyClaimResponse
{
    /** @var mixed */
    public $success;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->success = array_key_exists('success', $values) ? $values['success'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'success' => $this->success,
        );
    }
}

class SetMyClaimSharingRequest
{
    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $share;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->share = array_key_exists('share', $values) ? $values['share'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
            'share' => $this->share,
        );
    }
}

class SetMyClaimSharingResponse
{
    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
        );
    }
}

class MyClaimSetting
{
    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $keepVerified;

    /** @var mixed */
    public $sharedWithEveryApp;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->keepVerified = array_key_exists('keep_verified', $values) ? $values['keep_verified'] : null;
        $this->sharedWithEveryApp = array_key_exists('shared_with_every_app', $values) ? $values['shared_with_every_app'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
            'keep_verified' => $this->keepVerified,
            'shared_with_every_app' => $this->sharedWithEveryApp,
        );
    }
}

class MyClaimSettingsResponse
{
    /** @var mixed */
    public $settings;

    /** @var mixed */
    public $profiles;

    /** @var mixed */
    public $maxProfiles;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->settings = array_key_exists('settings', $values) ? $values['settings'] : null;
        $this->profiles = array_key_exists('profiles', $values) ? $values['profiles'] : null;
        $this->maxProfiles = array_key_exists('max_profiles', $values) ? $values['max_profiles'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'settings' => $this->settings,
            'profiles' => $this->profiles,
            'max_profiles' => $this->maxProfiles,
        );
    }
}

class SetMyClaimKeepVerifiedRequest
{
    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $keepVerified;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->keepVerified = array_key_exists('keep_verified', $values) ? $values['keep_verified'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
            'keep_verified' => $this->keepVerified,
        );
    }
}

class SetMyClaimKeepVerifiedResponse
{
    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
        );
    }
}

class Profile
{
    /** @var mixed */
    public $id;

    /** @var mixed */
    public $accountId;

    /** @var mixed */
    public $domain;

    /** @var mixed */
    public $isRoot;

    /** @var mixed */
    public $label;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->id = array_key_exists('id', $values) ? $values['id'] : null;
        $this->accountId = array_key_exists('account_id', $values) ? $values['account_id'] : null;
        $this->domain = array_key_exists('domain', $values) ? $values['domain'] : null;
        $this->isRoot = array_key_exists('is_root', $values) ? $values['is_root'] : null;
        $this->label = array_key_exists('label', $values) ? $values['label'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'id' => $this->id,
            'account_id' => $this->accountId,
            'domain' => $this->domain,
            'is_root' => $this->isRoot,
            'label' => $this->label,
        );
    }
}

class CreateProfileRequest
{
    /** @var mixed */
    public $label;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->label = array_key_exists('label', $values) ? $values['label'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'label' => $this->label,
        );
    }
}

class CreateProfileResponse
{
    /** @var mixed */
    public $profile;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->profile = array_key_exists('profile', $values) ? $values['profile'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'profile' => $this->profile,
        );
    }
}

class RequestVerificationRequest
{
    /** @var mixed */
    public $issuerDomain;

    /** @var mixed */
    public $requestedClaimTypes;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->issuerDomain = array_key_exists('issuer_domain', $values) ? $values['issuer_domain'] : null;
        $this->requestedClaimTypes = array_key_exists('requested_claim_types', $values) ? $values['requested_claim_types'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'issuer_domain' => $this->issuerDomain,
            'requested_claim_types' => $this->requestedClaimTypes,
        );
    }
}

class RequestVerificationResponse
{
    /** @var mixed */
    public $signedRequest;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signedRequest = array_key_exists('signed_request', $values) ? $values['signed_request'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signed_request' => $this->signedRequest,
        );
    }
}

class PasswordPolicy
{
    /** @var mixed */
    public $minLength;

    /** @var mixed */
    public $maxLength;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->minLength = array_key_exists('min_length', $values) ? $values['min_length'] : null;
        $this->maxLength = array_key_exists('max_length', $values) ? $values['max_length'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'min_length' => $this->minLength,
            'max_length' => $this->maxLength,
        );
    }
}

class BrowserSessionInfo
{
    /** @var mixed */
    public $user;

    /** @var mixed */
    public $issuedAt;

    /** @var mixed */
    public $authenticatedAt;

    /** @var mixed */
    public $expiresAt;

    /** @var mixed */
    public $authenticationMethods;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->user = array_key_exists('user', $values) ? $values['user'] : null;
        $this->issuedAt = array_key_exists('issued_at', $values) ? $values['issued_at'] : null;
        $this->authenticatedAt = array_key_exists('authenticated_at', $values) ? $values['authenticated_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
        $this->authenticationMethods = array_key_exists('authentication_methods', $values) ? $values['authentication_methods'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user' => $this->user,
            'issued_at' => $this->issuedAt,
            'authenticated_at' => $this->authenticatedAt,
            'expires_at' => $this->expiresAt,
            'authentication_methods' => $this->authenticationMethods,
        );
    }
}

class SignupRequest
{
    /** @var mixed */
    public $username;

    /** @var mixed */
    public $displayName;

    /** @var mixed */
    public $email;

    /** @var mixed */
    public $password;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->username = array_key_exists('username', $values) ? $values['username'] : null;
        $this->displayName = array_key_exists('display_name', $values) ? $values['display_name'] : null;
        $this->email = array_key_exists('email', $values) ? $values['email'] : null;
        $this->password = array_key_exists('password', $values) ? $values['password'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'username' => $this->username,
            'display_name' => $this->displayName,
            'email' => $this->email,
            'password' => $this->password,
        );
    }
}

class SessionPasswordLoginRequest
{
    /** @var mixed */
    public $username;

    /** @var mixed */
    public $password;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->username = array_key_exists('username', $values) ? $values['username'] : null;
        $this->password = array_key_exists('password', $values) ? $values['password'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'username' => $this->username,
            'password' => $this->password,
        );
    }
}

class SessionPasswordLoginResponse
{
    /** @var mixed */
    public $session;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->session = array_key_exists('session', $values) ? $values['session'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'session' => $this->session,
        );
    }
}

class SessionCurrentResponse
{
    /** @var mixed */
    public $session;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->session = array_key_exists('session', $values) ? $values['session'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'session' => $this->session,
        );
    }
}

class SessionLogoutResponse
{
    /** @var mixed */
    public $success;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->success = array_key_exists('success', $values) ? $values['success'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'success' => $this->success,
        );
    }
}

class IntrospectBrowserSessionRequest
{
    /** @var mixed */
    public $sessionCookie;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->sessionCookie = array_key_exists('session_cookie', $values) ? $values['session_cookie'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'session_cookie' => $this->sessionCookie,
        );
    }
}

class IntrospectBrowserSessionResponse
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $userDomain;

    /** @var mixed */
    public $authenticatedAt;

    /** @var mixed */
    public $expiresAt;

    /** @var mixed */
    public $authenticationMethods;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->userDomain = array_key_exists('user_domain', $values) ? $values['user_domain'] : null;
        $this->authenticatedAt = array_key_exists('authenticated_at', $values) ? $values['authenticated_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
        $this->authenticationMethods = array_key_exists('authentication_methods', $values) ? $values['authentication_methods'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'user_domain' => $this->userDomain,
            'authenticated_at' => $this->authenticatedAt,
            'expires_at' => $this->expiresAt,
            'authentication_methods' => $this->authenticationMethods,
        );
    }
}

class NotificationCapability
{
    /** @var mixed */
    public $purpose;

    /** @var mixed */
    public $channel;

    /** @var mixed */
    public $destinationKind;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->purpose = array_key_exists('purpose', $values) ? $values['purpose'] : null;
        $this->channel = array_key_exists('channel', $values) ? $values['channel'] : null;
        $this->destinationKind = array_key_exists('destination_kind', $values) ? $values['destination_kind'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'purpose' => $this->purpose,
            'channel' => $this->channel,
            'destination_kind' => $this->destinationKind,
        );
    }
}

class GetNotificationCapabilitiesResponse
{
    /** @var mixed */
    public $capabilities;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->capabilities = array_key_exists('capabilities', $values) ? $values['capabilities'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'capabilities' => $this->capabilities,
        );
    }
}

class VerifiedContactMethod
{
    /** @var mixed */
    public $id;

    /** @var mixed */
    public $channel;

    /** @var mixed */
    public $destination;

    /** @var mixed */
    public $verifiedAt;

    /** @var mixed */
    public $purposes;

    /** @var mixed */
    public $revokedAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->id = array_key_exists('id', $values) ? $values['id'] : null;
        $this->channel = array_key_exists('channel', $values) ? $values['channel'] : null;
        $this->destination = array_key_exists('destination', $values) ? $values['destination'] : null;
        $this->verifiedAt = array_key_exists('verified_at', $values) ? $values['verified_at'] : null;
        $this->purposes = array_key_exists('purposes', $values) ? $values['purposes'] : null;
        $this->revokedAt = array_key_exists('revoked_at', $values) ? $values['revoked_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'id' => $this->id,
            'channel' => $this->channel,
            'destination' => $this->destination,
            'verified_at' => $this->verifiedAt,
            'purposes' => $this->purposes,
            'revoked_at' => $this->revokedAt,
        );
    }
}

class ListVerifiedContactMethodsResponse
{
    /** @var mixed */
    public $contactMethods;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->contactMethods = array_key_exists('contact_methods', $values) ? $values['contact_methods'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'contact_methods' => $this->contactMethods,
        );
    }
}

class RevokeVerifiedContactMethodRequest
{
    /** @var mixed */
    public $contactMethodId;

    /** @var mixed */
    public $currentPassword;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->contactMethodId = array_key_exists('contact_method_id', $values) ? $values['contact_method_id'] : null;
        $this->currentPassword = array_key_exists('current_password', $values) ? $values['current_password'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'contact_method_id' => $this->contactMethodId,
            'current_password' => $this->currentPassword,
        );
    }
}

class RevokeVerifiedContactMethodResponse
{
    /** @var mixed */
    public $success;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->success = array_key_exists('success', $values) ? $values['success'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'success' => $this->success,
        );
    }
}

class RequestContactVerificationRequest
{
    /** @var mixed */
    public $channel;

    /** @var mixed */
    public $destination;

    /** @var mixed */
    public $currentPassword;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->channel = array_key_exists('channel', $values) ? $values['channel'] : null;
        $this->destination = array_key_exists('destination', $values) ? $values['destination'] : null;
        $this->currentPassword = array_key_exists('current_password', $values) ? $values['current_password'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'channel' => $this->channel,
            'destination' => $this->destination,
            'current_password' => $this->currentPassword,
        );
    }
}

class RequestContactVerificationResponse
{
    /** @var mixed */
    public $expiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'expires_at' => $this->expiresAt,
        );
    }
}

class ConfirmContactVerificationRequest
{
    /** @var mixed */
    public $token;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->token = array_key_exists('token', $values) ? $values['token'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'token' => $this->token,
        );
    }
}

class ConfirmContactVerificationResponse
{
    /** @var mixed */
    public $contactMethod;

    /** @var mixed */
    public $claims;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->contactMethod = array_key_exists('contact_method', $values) ? $values['contact_method'] : null;
        $this->claims = array_key_exists('claims', $values) ? $values['claims'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'contact_method' => $this->contactMethod,
            'claims' => $this->claims,
        );
    }
}

class RequestPasswordRecoveryRequest
{
    /** @var mixed */
    public $identifier;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->identifier = array_key_exists('identifier', $values) ? $values['identifier'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'identifier' => $this->identifier,
        );
    }
}

class RequestPasswordRecoveryResponse
{
    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
        );
    }
}

class ValidatePasswordRecoveryRequest
{
    /** @var mixed */
    public $token;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->token = array_key_exists('token', $values) ? $values['token'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'token' => $this->token,
        );
    }
}

class ValidatePasswordRecoveryResponse
{
    /** @var mixed */
    public $expiresAt;

    /** @var mixed */
    public $passwordPolicy;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
        $this->passwordPolicy = array_key_exists('password_policy', $values) ? $values['password_policy'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'expires_at' => $this->expiresAt,
            'password_policy' => $this->passwordPolicy,
        );
    }
}

class CompletePasswordRecoveryRequest
{
    /** @var mixed */
    public $token;

    /** @var mixed */
    public $newPassword;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->token = array_key_exists('token', $values) ? $values['token'] : null;
        $this->newPassword = array_key_exists('new_password', $values) ? $values['new_password'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'token' => $this->token,
            'new_password' => $this->newPassword,
        );
    }
}

class CompletePasswordRecoveryResponse
{
    /** @var mixed */
    public $success;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->success = array_key_exists('success', $values) ? $values['success'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'success' => $this->success,
        );
    }
}

class BrowserAuthorizationInspectRequest
{
    /** @var mixed */
    public $signedRequest;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signedRequest = array_key_exists('signed_request', $values) ? $values['signed_request'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signed_request' => $this->signedRequest,
        );
    }
}

class BrowserConsentClaim
{
    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $label;

    /** @var mixed */
    public $datatype;

    /** @var mixed */
    public $required;

    /** @var mixed */
    public $available;

    /** @var mixed */
    public $defaultGranted;

    /** @var mixed */
    public $policy;

    /** @var mixed */
    public $userSettable;

    /** @var mixed */
    public $maxBytes;

    /** @var mixed */
    public $requiresApproval;

    /** @var mixed */
    public $newlyRequested;

    /** @var mixed */
    public $homeVerified;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->label = array_key_exists('label', $values) ? $values['label'] : null;
        $this->datatype = array_key_exists('datatype', $values) ? $values['datatype'] : null;
        $this->required = array_key_exists('required', $values) ? $values['required'] : null;
        $this->available = array_key_exists('available', $values) ? $values['available'] : null;
        $this->defaultGranted = array_key_exists('default_granted', $values) ? $values['default_granted'] : null;
        $this->policy = array_key_exists('policy', $values) ? $values['policy'] : null;
        $this->userSettable = array_key_exists('user_settable', $values) ? $values['user_settable'] : null;
        $this->maxBytes = array_key_exists('max_bytes', $values) ? $values['max_bytes'] : null;
        $this->requiresApproval = array_key_exists('requires_approval', $values) ? $values['requires_approval'] : null;
        $this->newlyRequested = array_key_exists('newly_requested', $values) ? $values['newly_requested'] : null;
        $this->homeVerified = array_key_exists('home_verified', $values) ? $values['home_verified'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
            'label' => $this->label,
            'datatype' => $this->datatype,
            'required' => $this->required,
            'available' => $this->available,
            'default_granted' => $this->defaultGranted,
            'policy' => $this->policy,
            'user_settable' => $this->userSettable,
            'max_bytes' => $this->maxBytes,
            'requires_approval' => $this->requiresApproval,
            'newly_requested' => $this->newlyRequested,
            'home_verified' => $this->homeVerified,
        );
    }
}

class BrowserAuthorizationInspectResponse
{
    /** @var mixed */
    public $relyingParty;

    /** @var mixed */
    public $claims;

    /** @var mixed */
    public $requestReason;

    /** @var mixed */
    public $alreadyConsented;

    /** @var mixed */
    public $authorizedClaims;

    /** @var mixed */
    public $accessDenied;

    /** @var mixed */
    public $application;

    /** @var mixed */
    public $callbackHost;

    /** @var mixed */
    public $returnHost;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->relyingParty = array_key_exists('relying_party', $values) ? $values['relying_party'] : null;
        $this->claims = array_key_exists('claims', $values) ? $values['claims'] : null;
        $this->requestReason = array_key_exists('request_reason', $values) ? $values['request_reason'] : null;
        $this->alreadyConsented = array_key_exists('already_consented', $values) ? $values['already_consented'] : null;
        $this->authorizedClaims = array_key_exists('authorized_claims', $values) ? $values['authorized_claims'] : null;
        $this->accessDenied = array_key_exists('access_denied', $values) ? $values['access_denied'] : null;
        $this->application = array_key_exists('application', $values) ? $values['application'] : null;
        $this->callbackHost = array_key_exists('callback_host', $values) ? $values['callback_host'] : null;
        $this->returnHost = array_key_exists('return_host', $values) ? $values['return_host'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'relying_party' => $this->relyingParty,
            'claims' => $this->claims,
            'request_reason' => $this->requestReason,
            'already_consented' => $this->alreadyConsented,
            'authorized_claims' => $this->authorizedClaims,
            'access_denied' => $this->accessDenied,
            'application' => $this->application,
            'callback_host' => $this->callbackHost,
            'return_host' => $this->returnHost,
        );
    }
}

class BrowserAuthorizationCompleteRequest
{
    /** @var mixed */
    public $signedRequest;

    /** @var mixed */
    public $authorizedClaims;

    /** @var mixed */
    public $claimTypesToSet;

    /** @var mixed */
    public $claimValuesToSet;

    /** @var mixed */
    public $useStandingGrant;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signedRequest = array_key_exists('signed_request', $values) ? $values['signed_request'] : null;
        $this->authorizedClaims = array_key_exists('authorized_claims', $values) ? $values['authorized_claims'] : null;
        $this->claimTypesToSet = array_key_exists('claim_types_to_set', $values) ? $values['claim_types_to_set'] : null;
        $this->claimValuesToSet = array_key_exists('claim_values_to_set', $values) ? $values['claim_values_to_set'] : null;
        $this->useStandingGrant = array_key_exists('use_standing_grant', $values) ? $values['use_standing_grant'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signed_request' => $this->signedRequest,
            'authorized_claims' => $this->authorizedClaims,
            'claim_types_to_set' => $this->claimTypesToSet,
            'claim_values_to_set' => $this->claimValuesToSet,
            'use_standing_grant' => $this->useStandingGrant,
        );
    }
}

class BrowserAuthorizationCompleteResponse
{
    /** @var mixed */
    public $callbackUrl;

    /** @var mixed */
    public $encryptedToken;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->callbackUrl = array_key_exists('callback_url', $values) ? $values['callback_url'] : null;
        $this->encryptedToken = array_key_exists('encrypted_token', $values) ? $values['encrypted_token'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'callback_url' => $this->callbackUrl,
            'encrypted_token' => $this->encryptedToken,
        );
    }
}

class BrowserLocalRpInspectRequest
{
    /** @var mixed */
    public $signedRequest;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signedRequest = array_key_exists('signed_request', $values) ? $values['signed_request'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signed_request' => $this->signedRequest,
        );
    }
}

class BrowserLocalRpInspectResponse
{
    /** @var mixed */
    public $admission;

    /** @var mixed */
    public $appName;

    /** @var mixed */
    public $fingerprint;

    /** @var mixed */
    public $callbackHost;

    /** @var mixed */
    public $firstSeenAt;

    /** @var mixed */
    public $claims;

    /** @var mixed */
    public $requestReason;

    /** @var mixed */
    public $alreadyConsented;

    /** @var mixed */
    public $authorizedClaims;

    /** @var mixed */
    public $accessDenied;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->admission = array_key_exists('admission', $values) ? $values['admission'] : null;
        $this->appName = array_key_exists('app_name', $values) ? $values['app_name'] : null;
        $this->fingerprint = array_key_exists('fingerprint', $values) ? $values['fingerprint'] : null;
        $this->callbackHost = array_key_exists('callback_host', $values) ? $values['callback_host'] : null;
        $this->firstSeenAt = array_key_exists('first_seen_at', $values) ? $values['first_seen_at'] : null;
        $this->claims = array_key_exists('claims', $values) ? $values['claims'] : null;
        $this->requestReason = array_key_exists('request_reason', $values) ? $values['request_reason'] : null;
        $this->alreadyConsented = array_key_exists('already_consented', $values) ? $values['already_consented'] : null;
        $this->authorizedClaims = array_key_exists('authorized_claims', $values) ? $values['authorized_claims'] : null;
        $this->accessDenied = array_key_exists('access_denied', $values) ? $values['access_denied'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'admission' => $this->admission,
            'app_name' => $this->appName,
            'fingerprint' => $this->fingerprint,
            'callback_host' => $this->callbackHost,
            'first_seen_at' => $this->firstSeenAt,
            'claims' => $this->claims,
            'request_reason' => $this->requestReason,
            'already_consented' => $this->alreadyConsented,
            'authorized_claims' => $this->authorizedClaims,
            'access_denied' => $this->accessDenied,
        );
    }
}

class BrowserLocalRpCompleteRequest
{
    /** @var mixed */
    public $signedRequest;

    /** @var mixed */
    public $authorizedClaims;

    /** @var mixed */
    public $claimTypesToSet;

    /** @var mixed */
    public $claimValuesToSet;

    /** @var mixed */
    public $useStandingGrant;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signedRequest = array_key_exists('signed_request', $values) ? $values['signed_request'] : null;
        $this->authorizedClaims = array_key_exists('authorized_claims', $values) ? $values['authorized_claims'] : null;
        $this->claimTypesToSet = array_key_exists('claim_types_to_set', $values) ? $values['claim_types_to_set'] : null;
        $this->claimValuesToSet = array_key_exists('claim_values_to_set', $values) ? $values['claim_values_to_set'] : null;
        $this->useStandingGrant = array_key_exists('use_standing_grant', $values) ? $values['use_standing_grant'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signed_request' => $this->signedRequest,
            'authorized_claims' => $this->authorizedClaims,
            'claim_types_to_set' => $this->claimTypesToSet,
            'claim_values_to_set' => $this->claimValuesToSet,
            'use_standing_grant' => $this->useStandingGrant,
        );
    }
}

class BrowserLocalRpCompleteResponse
{
    /** @var mixed */
    public $callbackUrl;

    /** @var mixed */
    public $encryptedToken;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->callbackUrl = array_key_exists('callback_url', $values) ? $values['callback_url'] : null;
        $this->encryptedToken = array_key_exists('encrypted_token', $values) ? $values['encrypted_token'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'callback_url' => $this->callbackUrl,
            'encrypted_token' => $this->encryptedToken,
        );
    }
}

class UiTheme
{
    /** @var mixed */
    public $stylesheetUrl;

    /** @var mixed */
    public $logoUrl;

    /** @var mixed */
    public $faviconUrl;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->stylesheetUrl = array_key_exists('stylesheet_url', $values) ? $values['stylesheet_url'] : null;
        $this->logoUrl = array_key_exists('logo_url', $values) ? $values['logo_url'] : null;
        $this->faviconUrl = array_key_exists('favicon_url', $values) ? $values['favicon_url'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'stylesheet_url' => $this->stylesheetUrl,
            'logo_url' => $this->logoUrl,
            'favicon_url' => $this->faviconUrl,
        );
    }
}

class UiExtension
{
    /** @var mixed */
    public $id;

    /** @var mixed */
    public $moduleUrl;

    /** @var mixed */
    public $apiVersion;

    /** @var mixed */
    public $stylesheetUrl;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->id = array_key_exists('id', $values) ? $values['id'] : null;
        $this->moduleUrl = array_key_exists('module_url', $values) ? $values['module_url'] : null;
        $this->apiVersion = array_key_exists('api_version', $values) ? $values['api_version'] : null;
        $this->stylesheetUrl = array_key_exists('stylesheet_url', $values) ? $values['stylesheet_url'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'id' => $this->id,
            'module_url' => $this->moduleUrl,
            'api_version' => $this->apiVersion,
            'stylesheet_url' => $this->stylesheetUrl,
        );
    }
}

class UiDisplaySettings
{
    /** @var mixed */
    public $siteName;

    /** @var mixed */
    public $supportUrl;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->siteName = array_key_exists('site_name', $values) ? $values['site_name'] : null;
        $this->supportUrl = array_key_exists('support_url', $values) ? $values['support_url'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'site_name' => $this->siteName,
            'support_url' => $this->supportUrl,
        );
    }
}

class GetUiConfigurationResponse
{
    /** @var mixed */
    public $hostApiVersion;

    /** @var mixed */
    public $domain;

    /** @var mixed */
    public $publicOrigin;

    /** @var mixed */
    public $capabilities;

    /** @var mixed */
    public $display;

    /** @var mixed */
    public $theme;

    /** @var mixed */
    public $extensions;

    /** @var mixed */
    public $passwordPolicy;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->hostApiVersion = array_key_exists('host_api_version', $values) ? $values['host_api_version'] : null;
        $this->domain = array_key_exists('domain', $values) ? $values['domain'] : null;
        $this->publicOrigin = array_key_exists('public_origin', $values) ? $values['public_origin'] : null;
        $this->capabilities = array_key_exists('capabilities', $values) ? $values['capabilities'] : null;
        $this->display = array_key_exists('display', $values) ? $values['display'] : null;
        $this->theme = array_key_exists('theme', $values) ? $values['theme'] : null;
        $this->extensions = array_key_exists('extensions', $values) ? $values['extensions'] : null;
        $this->passwordPolicy = array_key_exists('password_policy', $values) ? $values['password_policy'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'host_api_version' => $this->hostApiVersion,
            'domain' => $this->domain,
            'public_origin' => $this->publicOrigin,
            'capabilities' => $this->capabilities,
            'display' => $this->display,
            'theme' => $this->theme,
            'extensions' => $this->extensions,
            'password_policy' => $this->passwordPolicy,
        );
    }
}

class RpSignRequest
{
    /** @var mixed */
    public $callbackUrl;

    /** @var mixed */
    public $nonce;

    /** @var mixed */
    public $requestedClaims;

    /** @var mixed */
    public $authenticationRequirements;

    /** @var mixed */
    public $flowContext;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->callbackUrl = array_key_exists('callback_url', $values) ? $values['callback_url'] : null;
        $this->nonce = array_key_exists('nonce', $values) ? $values['nonce'] : null;
        $this->requestedClaims = array_key_exists('requested_claims', $values) ? $values['requested_claims'] : null;
        $this->authenticationRequirements = array_key_exists('authentication_requirements', $values) ? $values['authentication_requirements'] : null;
        $this->flowContext = array_key_exists('flow_context', $values) ? $values['flow_context'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'callback_url' => $this->callbackUrl,
            'nonce' => $this->nonce,
            'requested_claims' => $this->requestedClaims,
            'authentication_requirements' => $this->authenticationRequirements,
            'flow_context' => $this->flowContext,
        );
    }
}

class RpSignResponse
{
    /** @var mixed */
    public $signedRequest;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signedRequest = array_key_exists('signed_request', $values) ? $values['signed_request'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signed_request' => $this->signedRequest,
        );
    }
}

class RpDecryptRequest
{
    /** @var mixed */
    public $encryptedToken;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->encryptedToken = array_key_exists('encrypted_token', $values) ? $values['encrypted_token'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'encrypted_token' => $this->encryptedToken,
        );
    }
}

class RpDecryptResponse
{
    /** @var mixed */
    public $signedAssertion;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signedAssertion = array_key_exists('signed_assertion', $values) ? $values['signed_assertion'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signed_assertion' => $this->signedAssertion,
        );
    }
}

class RpVerifyRequest
{
    /** @var mixed */
    public $signedAssertion;

    /** @var mixed */
    public $expectedDomain;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signedAssertion = array_key_exists('signed_assertion', $values) ? $values['signed_assertion'] : null;
        $this->expectedDomain = array_key_exists('expected_domain', $values) ? $values['expected_domain'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signed_assertion' => $this->signedAssertion,
            'expected_domain' => $this->expectedDomain,
        );
    }
}

class RpVerifyResponse
{
    /** @var mixed */
    public $assertion;

    /** @var mixed */
    public $verified;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->assertion = array_key_exists('assertion', $values) ? $values['assertion'] : null;
        $this->verified = array_key_exists('verified', $values) ? $values['verified'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'assertion' => $this->assertion,
            'verified' => $this->verified,
        );
    }
}

final class ClaimCheckStatus
{
    const VALID = 'valid';
    const WRONG_SUBJECT = 'wrong_subject';
    const BAD_TIMESTAMP = 'bad_timestamp';
    const UNSIGNED = 'unsigned';
    const REVOKED = 'revoked';
    const EXPIRED = 'expired';
    const KEYS_UNAVAILABLE = 'keys_unavailable';
    const KEY_NOT_VALID = 'key_not_valid';
    const BAD_SIGNATURE = 'bad_signature';

    private static $byNumber = array(1 => self::VALID, 2 => self::WRONG_SUBJECT, 3 => self::BAD_TIMESTAMP, 4 => self::UNSIGNED, 5 => self::REVOKED, 6 => self::EXPIRED, 7 => self::KEYS_UNAVAILABLE, 8 => self::KEY_NOT_VALID, 9 => self::BAD_SIGNATURE);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown ClaimCheckStatus member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown ClaimCheckStatus number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

class DomainSignatureCheck
{
    /** @var mixed */
    public $domain;

    /** @var mixed */
    public $status;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->domain = array_key_exists('domain', $values) ? $values['domain'] : null;
        $this->status = array_key_exists('status', $values) ? $values['status'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'domain' => $this->domain,
            'status' => $this->status,
        );
    }
}

class ClaimCheck
{
    /** @var mixed */
    public $claimId;

    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $claimStatus;

    /** @var mixed */
    public $signingDomains;

    /** @var mixed */
    public $verified;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimId = array_key_exists('claim_id', $values) ? $values['claim_id'] : null;
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->claimStatus = array_key_exists('claim_status', $values) ? $values['claim_status'] : null;
        $this->signingDomains = array_key_exists('signing_domains', $values) ? $values['signing_domains'] : null;
        $this->verified = array_key_exists('verified', $values) ? $values['verified'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_id' => $this->claimId,
            'claim_type' => $this->claimType,
            'claim_status' => $this->claimStatus,
            'signing_domains' => $this->signingDomains,
            'verified' => $this->verified,
        );
    }
}

class RpVerifyClaimsRequest
{
    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $claims;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->claims = array_key_exists('claims', $values) ? $values['claims'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_domain' => $this->subjectDomain,
            'user_id' => $this->userId,
            'claims' => $this->claims,
        );
    }
}

class RpVerifyClaimsResponse
{
    /** @var mixed */
    public $checks;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->checks = array_key_exists('checks', $values) ? $values['checks'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'checks' => $this->checks,
        );
    }
}

class RpUserInfoRequest
{
    /** @var mixed */
    public $token;

    /** @var mixed */
    public $apiBase;

    /** @var mixed */
    public $domain;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->token = array_key_exists('token', $values) ? $values['token'] : null;
        $this->apiBase = array_key_exists('api_base', $values) ? $values['api_base'] : null;
        $this->domain = array_key_exists('domain', $values) ? $values['domain'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'token' => $this->token,
            'api_base' => $this->apiBase,
            'domain' => $this->domain,
        );
    }
}

class RpError
{
    /** @var mixed */
    public $code;

    /** @var mixed */
    public $message;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->code = array_key_exists('code', $values) ? $values['code'] : null;
        $this->message = array_key_exists('message', $values) ? $values['message'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'code' => $this->code,
            'message' => $this->message,
        );
    }
}

class RpIssueAttestationRequest
{
    /** @var mixed */
    public $signedRequest;

    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $claimValue;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signedRequest = array_key_exists('signed_request', $values) ? $values['signed_request'] : null;
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->claimValue = array_key_exists('claim_value', $values) ? $values['claim_value'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signed_request' => $this->signedRequest,
            'claim_type' => $this->claimType,
            'claim_value' => $this->claimValue,
        );
    }
}

class RpIssueAttestationResponse
{
    /** @var mixed */
    public $claim;

    /** @var mixed */
    public $deposited;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claim = array_key_exists('claim', $values) ? $values['claim'] : null;
        $this->deposited = array_key_exists('deposited', $values) ? $values['deposited'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim' => $this->claim,
            'deposited' => $this->deposited,
        );
    }
}

class AuthorizeValidateRequest
{
    /** @var mixed */
    public $signedRequest;

    /** @var mixed */
    public $userId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signedRequest = array_key_exists('signed_request', $values) ? $values['signed_request'] : null;
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signed_request' => $this->signedRequest,
            'user_id' => $this->userId,
        );
    }
}

class AuthorizeValidateResponse
{
    /** @var mixed */
    public $relyingParty;

    /** @var mixed */
    public $callbackUrl;

    /** @var mixed */
    public $requestedClaims;

    /** @var mixed */
    public $alreadyConsented;

    /** @var mixed */
    public $authorizedClaims;

    /** @var mixed */
    public $newlyRequestedClaims;

    /** @var mixed */
    public $accessDenied;

    /** @var mixed */
    public $application;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->relyingParty = array_key_exists('relying_party', $values) ? $values['relying_party'] : null;
        $this->callbackUrl = array_key_exists('callback_url', $values) ? $values['callback_url'] : null;
        $this->requestedClaims = array_key_exists('requested_claims', $values) ? $values['requested_claims'] : null;
        $this->alreadyConsented = array_key_exists('already_consented', $values) ? $values['already_consented'] : null;
        $this->authorizedClaims = array_key_exists('authorized_claims', $values) ? $values['authorized_claims'] : null;
        $this->newlyRequestedClaims = array_key_exists('newly_requested_claims', $values) ? $values['newly_requested_claims'] : null;
        $this->accessDenied = array_key_exists('access_denied', $values) ? $values['access_denied'] : null;
        $this->application = array_key_exists('application', $values) ? $values['application'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'relying_party' => $this->relyingParty,
            'callback_url' => $this->callbackUrl,
            'requested_claims' => $this->requestedClaims,
            'already_consented' => $this->alreadyConsented,
            'authorized_claims' => $this->authorizedClaims,
            'newly_requested_claims' => $this->newlyRequestedClaims,
            'access_denied' => $this->accessDenied,
            'application' => $this->application,
        );
    }
}

class AuthorizeFinalizeRequest
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $signedRequest;

    /** @var mixed */
    public $authorizedClaims;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->signedRequest = array_key_exists('signed_request', $values) ? $values['signed_request'] : null;
        $this->authorizedClaims = array_key_exists('authorized_claims', $values) ? $values['authorized_claims'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'signed_request' => $this->signedRequest,
            'authorized_claims' => $this->authorizedClaims,
        );
    }
}

class AuthorizeFinalizeResponse
{
    /** @var mixed */
    public $callbackUrl;

    /** @var mixed */
    public $encryptedToken;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->callbackUrl = array_key_exists('callback_url', $values) ? $values['callback_url'] : null;
        $this->encryptedToken = array_key_exists('encrypted_token', $values) ? $values['encrypted_token'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'callback_url' => $this->callbackUrl,
            'encrypted_token' => $this->encryptedToken,
        );
    }
}

final class ApiErrorCode
{
    const REQUEST_ALREADY_USED = 'request_already_used';
    const RP_KEY_FETCH_FAILED = 'rp_key_fetch_failed';
    const RP_ENCRYPT_KEY_UNTRUSTED = 'rp_encrypt_key_untrusted';
    const SIGNING_FAILED = 'signing_failed';
    const STORAGE_FAILED = 'storage_failed';
    const BAD_REQUEST = 'bad_request';
    const UNAUTHORIZED = 'unauthorized';
    const FORBIDDEN = 'forbidden';
    const NOT_FOUND = 'not_found';
    const INTERNAL = 'internal';

    private static $byNumber = array(1 => self::REQUEST_ALREADY_USED, 2 => self::RP_KEY_FETCH_FAILED, 3 => self::RP_ENCRYPT_KEY_UNTRUSTED, 4 => self::SIGNING_FAILED, 5 => self::STORAGE_FAILED, 6 => self::BAD_REQUEST, 7 => self::UNAUTHORIZED, 8 => self::FORBIDDEN, 9 => self::NOT_FOUND, 10 => self::INTERNAL);

    public static function toNumber($member)
    {
        static $byMember = null;
        if ($byMember === null) $byMember = array_flip(self::$byNumber);
        if (!is_string($member) || !isset($byMember[$member])) throw new \InvalidArgumentException('unknown ApiErrorCode member');
        return $byMember[$member];
    }

    public static function fromNumber($number)
    {
        if (!is_int($number) || !isset(self::$byNumber[$number])) throw new \InvalidArgumentException('unknown ApiErrorCode number');
        return self::$byNumber[$number];
    }

    private function __construct() {}
}

class ApiError
{
    /** @var mixed */
    public $code;

    /** @var mixed */
    public $message;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->code = array_key_exists('code', $values) ? $values['code'] : null;
        $this->message = array_key_exists('message', $values) ? $values['message'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'code' => $this->code,
            'message' => $this->message,
        );
    }
}

class LocalRpDescriptor
{
    /** @var mixed */
    public $appName;

    /** @var mixed */
    public $localDomainHint;

    /** @var mixed */
    public $signingAlgorithm;

    /** @var mixed */
    public $signingPublicKey;

    /** @var mixed */
    public $encryptionAlgorithm;

    /** @var mixed */
    public $encryptionPublicKey;

    /** @var mixed */
    public $fingerprint;

    /** @var mixed */
    public $supportedSuites;

    /** @var mixed */
    public $createdAt;

    /** @var mixed */
    public $expiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->appName = array_key_exists('app_name', $values) ? $values['app_name'] : null;
        $this->localDomainHint = array_key_exists('local_domain_hint', $values) ? $values['local_domain_hint'] : null;
        $this->signingAlgorithm = array_key_exists('signing_algorithm', $values) ? $values['signing_algorithm'] : null;
        $this->signingPublicKey = array_key_exists('signing_public_key', $values) ? $values['signing_public_key'] : null;
        $this->encryptionAlgorithm = array_key_exists('encryption_algorithm', $values) ? $values['encryption_algorithm'] : null;
        $this->encryptionPublicKey = array_key_exists('encryption_public_key', $values) ? $values['encryption_public_key'] : null;
        $this->fingerprint = array_key_exists('fingerprint', $values) ? $values['fingerprint'] : null;
        $this->supportedSuites = array_key_exists('supported_suites', $values) ? $values['supported_suites'] : null;
        $this->createdAt = array_key_exists('created_at', $values) ? $values['created_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'app_name' => $this->appName,
            'local_domain_hint' => $this->localDomainHint,
            'signing_algorithm' => $this->signingAlgorithm,
            'signing_public_key' => $this->signingPublicKey,
            'encryption_algorithm' => $this->encryptionAlgorithm,
            'encryption_public_key' => $this->encryptionPublicKey,
            'fingerprint' => $this->fingerprint,
            'supported_suites' => $this->supportedSuites,
            'created_at' => $this->createdAt,
            'expires_at' => $this->expiresAt,
        );
    }
}

class SignedLocalRpDescriptor
{
    /** @var mixed */
    public $descriptor;

    /** @var mixed */
    public $signature;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->descriptor = array_key_exists('descriptor', $values) ? $values['descriptor'] : null;
        $this->signature = array_key_exists('signature', $values) ? $values['signature'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'descriptor' => $this->descriptor,
            'signature' => $this->signature,
        );
    }
}

class LocalRpLoginRequest
{
    /** @var mixed */
    public $descriptor;

    /** @var mixed */
    public $callbackUrl;

    /** @var mixed */
    public $nonce;

    /** @var mixed */
    public $state;

    /** @var mixed */
    public $requestedClaims;

    /** @var mixed */
    public $requiredClaims;

    /** @var mixed */
    public $authenticationRequirements;

    /** @var mixed */
    public $flowContext;

    /** @var mixed */
    public $issuedAt;

    /** @var mixed */
    public $expiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->descriptor = array_key_exists('descriptor', $values) ? $values['descriptor'] : null;
        $this->callbackUrl = array_key_exists('callback_url', $values) ? $values['callback_url'] : null;
        $this->nonce = array_key_exists('nonce', $values) ? $values['nonce'] : null;
        $this->state = array_key_exists('state', $values) ? $values['state'] : null;
        $this->requestedClaims = array_key_exists('requested_claims', $values) ? $values['requested_claims'] : null;
        $this->requiredClaims = array_key_exists('required_claims', $values) ? $values['required_claims'] : null;
        $this->authenticationRequirements = array_key_exists('authentication_requirements', $values) ? $values['authentication_requirements'] : null;
        $this->flowContext = array_key_exists('flow_context', $values) ? $values['flow_context'] : null;
        $this->issuedAt = array_key_exists('issued_at', $values) ? $values['issued_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'descriptor' => $this->descriptor,
            'callback_url' => $this->callbackUrl,
            'nonce' => $this->nonce,
            'state' => $this->state,
            'requested_claims' => $this->requestedClaims,
            'required_claims' => $this->requiredClaims,
            'authentication_requirements' => $this->authenticationRequirements,
            'flow_context' => $this->flowContext,
            'issued_at' => $this->issuedAt,
            'expires_at' => $this->expiresAt,
        );
    }
}

class SignedLocalRpLoginRequest
{
    /** @var mixed */
    public $request;

    /** @var mixed */
    public $signature;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->request = array_key_exists('request', $values) ? $values['request'] : null;
        $this->signature = array_key_exists('signature', $values) ? $values['signature'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'request' => $this->request,
            'signature' => $this->signature,
        );
    }
}

class LocalRpCallbackHeader
{
    /** @var mixed */
    public $fingerprint;

    /** @var mixed */
    public $nonce;

    /** @var mixed */
    public $state;

    /** @var mixed */
    public $suite;

    /** @var mixed */
    public $kem;

    /** @var mixed */
    public $kemCiphertext;

    /** @var mixed */
    public $aeadNonce;

    /** @var mixed */
    public $issuedAt;

    /** @var mixed */
    public $expiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->fingerprint = array_key_exists('fingerprint', $values) ? $values['fingerprint'] : null;
        $this->nonce = array_key_exists('nonce', $values) ? $values['nonce'] : null;
        $this->state = array_key_exists('state', $values) ? $values['state'] : null;
        $this->suite = array_key_exists('suite', $values) ? $values['suite'] : null;
        $this->kem = array_key_exists('kem', $values) ? $values['kem'] : null;
        $this->kemCiphertext = array_key_exists('kem_ciphertext', $values) ? $values['kem_ciphertext'] : null;
        $this->aeadNonce = array_key_exists('aead_nonce', $values) ? $values['aead_nonce'] : null;
        $this->issuedAt = array_key_exists('issued_at', $values) ? $values['issued_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'fingerprint' => $this->fingerprint,
            'nonce' => $this->nonce,
            'state' => $this->state,
            'suite' => $this->suite,
            'kem' => $this->kem,
            'kem_ciphertext' => $this->kemCiphertext,
            'aead_nonce' => $this->aeadNonce,
            'issued_at' => $this->issuedAt,
            'expires_at' => $this->expiresAt,
        );
    }
}

class LocalRpEncryptedCallback
{
    /** @var mixed */
    public $header;

    /** @var mixed */
    public $ciphertext;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->header = array_key_exists('header', $values) ? $values['header'] : null;
        $this->ciphertext = array_key_exists('ciphertext', $values) ? $values['ciphertext'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'header' => $this->header,
            'ciphertext' => $this->ciphertext,
        );
    }
}

class LocalRpCallbackPayload
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $userDomain;

    /** @var mixed */
    public $claimTicket;

    /** @var mixed */
    public $audienceFingerprint;

    /** @var mixed */
    public $callbackUrl;

    /** @var mixed */
    public $nonce;

    /** @var mixed */
    public $state;

    /** @var mixed */
    public $issuedAt;

    /** @var mixed */
    public $expiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->userDomain = array_key_exists('user_domain', $values) ? $values['user_domain'] : null;
        $this->claimTicket = array_key_exists('claim_ticket', $values) ? $values['claim_ticket'] : null;
        $this->audienceFingerprint = array_key_exists('audience_fingerprint', $values) ? $values['audience_fingerprint'] : null;
        $this->callbackUrl = array_key_exists('callback_url', $values) ? $values['callback_url'] : null;
        $this->nonce = array_key_exists('nonce', $values) ? $values['nonce'] : null;
        $this->state = array_key_exists('state', $values) ? $values['state'] : null;
        $this->issuedAt = array_key_exists('issued_at', $values) ? $values['issued_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'user_domain' => $this->userDomain,
            'claim_ticket' => $this->claimTicket,
            'audience_fingerprint' => $this->audienceFingerprint,
            'callback_url' => $this->callbackUrl,
            'nonce' => $this->nonce,
            'state' => $this->state,
            'issued_at' => $this->issuedAt,
            'expires_at' => $this->expiresAt,
        );
    }
}

class SignedLocalRpCallbackPayload
{
    /** @var mixed */
    public $payload;

    /** @var mixed */
    public $signingKeyId;

    /** @var mixed */
    public $signature;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->payload = array_key_exists('payload', $values) ? $values['payload'] : null;
        $this->signingKeyId = array_key_exists('signing_key_id', $values) ? $values['signing_key_id'] : null;
        $this->signature = array_key_exists('signature', $values) ? $values['signature'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'payload' => $this->payload,
            'signing_key_id' => $this->signingKeyId,
            'signature' => $this->signature,
        );
    }
}

class LocalRpTicketRedemptionRequest
{
    /** @var mixed */
    public $claimTicket;

    /** @var mixed */
    public $fingerprint;

    /** @var mixed */
    public $issuedAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimTicket = array_key_exists('claim_ticket', $values) ? $values['claim_ticket'] : null;
        $this->fingerprint = array_key_exists('fingerprint', $values) ? $values['fingerprint'] : null;
        $this->issuedAt = array_key_exists('issued_at', $values) ? $values['issued_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_ticket' => $this->claimTicket,
            'fingerprint' => $this->fingerprint,
            'issued_at' => $this->issuedAt,
        );
    }
}

class SignedLocalRpTicketRedemptionRequest
{
    /** @var mixed */
    public $request;

    /** @var mixed */
    public $signature;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->request = array_key_exists('request', $values) ? $values['request'] : null;
        $this->signature = array_key_exists('signature', $values) ? $values['signature'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'request' => $this->request,
            'signature' => $this->signature,
        );
    }
}

class LocalRpTicketRedemptionResponse
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $userDomain;

    /** @var mixed */
    public $claims;

    /** @var mixed */
    public $ticketExpiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->userDomain = array_key_exists('user_domain', $values) ? $values['user_domain'] : null;
        $this->claims = array_key_exists('claims', $values) ? $values['claims'] : null;
        $this->ticketExpiresAt = array_key_exists('ticket_expires_at', $values) ? $values['ticket_expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'user_domain' => $this->userDomain,
            'claims' => $this->claims,
            'ticket_expires_at' => $this->ticketExpiresAt,
        );
    }
}

class AdminLocalRp
{
    /** @var mixed */
    public $fingerprint;

    /** @var mixed */
    public $signingAlgorithm;

    /** @var mixed */
    public $signingPublicKey;

    /** @var mixed */
    public $encryptionAlgorithm;

    /** @var mixed */
    public $encryptionPublicKey;

    /** @var mixed */
    public $appName;

    /** @var mixed */
    public $localDomainHint;

    /** @var mixed */
    public $status;

    /** @var mixed */
    public $createdAt;

    /** @var mixed */
    public $updatedAt;

    /** @var mixed */
    public $expiresAt;

    /** @var mixed */
    public $lastSeenAt;

    /** @var mixed */
    public $adminNotes;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->fingerprint = array_key_exists('fingerprint', $values) ? $values['fingerprint'] : null;
        $this->signingAlgorithm = array_key_exists('signing_algorithm', $values) ? $values['signing_algorithm'] : null;
        $this->signingPublicKey = array_key_exists('signing_public_key', $values) ? $values['signing_public_key'] : null;
        $this->encryptionAlgorithm = array_key_exists('encryption_algorithm', $values) ? $values['encryption_algorithm'] : null;
        $this->encryptionPublicKey = array_key_exists('encryption_public_key', $values) ? $values['encryption_public_key'] : null;
        $this->appName = array_key_exists('app_name', $values) ? $values['app_name'] : null;
        $this->localDomainHint = array_key_exists('local_domain_hint', $values) ? $values['local_domain_hint'] : null;
        $this->status = array_key_exists('status', $values) ? $values['status'] : null;
        $this->createdAt = array_key_exists('created_at', $values) ? $values['created_at'] : null;
        $this->updatedAt = array_key_exists('updated_at', $values) ? $values['updated_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
        $this->lastSeenAt = array_key_exists('last_seen_at', $values) ? $values['last_seen_at'] : null;
        $this->adminNotes = array_key_exists('admin_notes', $values) ? $values['admin_notes'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'fingerprint' => $this->fingerprint,
            'signing_algorithm' => $this->signingAlgorithm,
            'signing_public_key' => $this->signingPublicKey,
            'encryption_algorithm' => $this->encryptionAlgorithm,
            'encryption_public_key' => $this->encryptionPublicKey,
            'app_name' => $this->appName,
            'local_domain_hint' => $this->localDomainHint,
            'status' => $this->status,
            'created_at' => $this->createdAt,
            'updated_at' => $this->updatedAt,
            'expires_at' => $this->expiresAt,
            'last_seen_at' => $this->lastSeenAt,
            'admin_notes' => $this->adminNotes,
        );
    }
}

class ListLocalRpsRequest
{
    /** @var mixed */
    public $offset;

    /** @var mixed */
    public $limit;

    /** @var mixed */
    public $status;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->offset = array_key_exists('offset', $values) ? $values['offset'] : null;
        $this->limit = array_key_exists('limit', $values) ? $values['limit'] : null;
        $this->status = array_key_exists('status', $values) ? $values['status'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'offset' => $this->offset,
            'limit' => $this->limit,
            'status' => $this->status,
        );
    }
}

class ListLocalRpsResponse
{
    /** @var mixed */
    public $localRps;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->localRps = array_key_exists('local_rps', $values) ? $values['local_rps'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'local_rps' => $this->localRps,
        );
    }
}

class GetLocalRpRequest
{
    /** @var mixed */
    public $fingerprint;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->fingerprint = array_key_exists('fingerprint', $values) ? $values['fingerprint'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'fingerprint' => $this->fingerprint,
        );
    }
}

class GetLocalRpResponse
{
    /** @var mixed */
    public $localRp;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->localRp = array_key_exists('local_rp', $values) ? $values['local_rp'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'local_rp' => $this->localRp,
        );
    }
}

class ApproveLocalRpRequest
{
    /** @var mixed */
    public $fingerprint;

    /** @var mixed */
    public $adminNotes;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->fingerprint = array_key_exists('fingerprint', $values) ? $values['fingerprint'] : null;
        $this->adminNotes = array_key_exists('admin_notes', $values) ? $values['admin_notes'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'fingerprint' => $this->fingerprint,
            'admin_notes' => $this->adminNotes,
        );
    }
}

class ApproveLocalRpResponse
{
    /** @var mixed */
    public $localRp;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->localRp = array_key_exists('local_rp', $values) ? $values['local_rp'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'local_rp' => $this->localRp,
        );
    }
}

class DenyLocalRpRequest
{
    /** @var mixed */
    public $fingerprint;

    /** @var mixed */
    public $adminNotes;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->fingerprint = array_key_exists('fingerprint', $values) ? $values['fingerprint'] : null;
        $this->adminNotes = array_key_exists('admin_notes', $values) ? $values['admin_notes'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'fingerprint' => $this->fingerprint,
            'admin_notes' => $this->adminNotes,
        );
    }
}

class DenyLocalRpResponse
{
    /** @var mixed */
    public $localRp;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->localRp = array_key_exists('local_rp', $values) ? $values['local_rp'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'local_rp' => $this->localRp,
        );
    }
}

class RevokeLocalRpRequest
{
    /** @var mixed */
    public $fingerprint;

    /** @var mixed */
    public $adminNotes;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->fingerprint = array_key_exists('fingerprint', $values) ? $values['fingerprint'] : null;
        $this->adminNotes = array_key_exists('admin_notes', $values) ? $values['admin_notes'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'fingerprint' => $this->fingerprint,
            'admin_notes' => $this->adminNotes,
        );
    }
}

class RevokeLocalRpResponse
{
    /** @var mixed */
    public $localRp;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->localRp = array_key_exists('local_rp', $values) ? $values['local_rp'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'local_rp' => $this->localRp,
        );
    }
}

class GetLocalRpPolicyRequest
{
    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
        );
    }
}

class GetLocalRpPolicyResponse
{
    /** @var mixed */
    public $policy;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->policy = array_key_exists('policy', $values) ? $values['policy'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'policy' => $this->policy,
        );
    }
}

class SetLocalRpPolicyRequest
{
    /** @var mixed */
    public $policy;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->policy = array_key_exists('policy', $values) ? $values['policy'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'policy' => $this->policy,
        );
    }
}

class SetLocalRpPolicyResponse
{
    /** @var mixed */
    public $policy;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->policy = array_key_exists('policy', $values) ? $values['policy'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'policy' => $this->policy,
        );
    }
}

class SignInPolicy
{
    /** @var mixed */
    public $signInHours;

    /** @var mixed */
    public $defaultSignInHours;

    /** @var mixed */
    public $minSignInHours;

    /** @var mixed */
    public $maxSignInHours;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signInHours = array_key_exists('sign_in_hours', $values) ? $values['sign_in_hours'] : null;
        $this->defaultSignInHours = array_key_exists('default_sign_in_hours', $values) ? $values['default_sign_in_hours'] : null;
        $this->minSignInHours = array_key_exists('min_sign_in_hours', $values) ? $values['min_sign_in_hours'] : null;
        $this->maxSignInHours = array_key_exists('max_sign_in_hours', $values) ? $values['max_sign_in_hours'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'sign_in_hours' => $this->signInHours,
            'default_sign_in_hours' => $this->defaultSignInHours,
            'min_sign_in_hours' => $this->minSignInHours,
            'max_sign_in_hours' => $this->maxSignInHours,
        );
    }
}

class SetSignInPolicyRequest
{
    /** @var mixed */
    public $signInHours;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signInHours = array_key_exists('sign_in_hours', $values) ? $values['sign_in_hours'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'sign_in_hours' => $this->signInHours,
        );
    }
}

class SetUserPasswordLockRequest
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $locked;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->locked = array_key_exists('locked', $values) ? $values['locked'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'locked' => $this->locked,
        );
    }
}

class SetUserPasswordLockResponse
{
    /** @var mixed */
    public $user;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->user = array_key_exists('user', $values) ? $values['user'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user' => $this->user,
        );
    }
}

class AppAccessTarget
{
    /** @var mixed */
    public $kind;

    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $groupName;

    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $claimOperator;

    /** @var mixed */
    public $claimValue;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->kind = array_key_exists('kind', $values) ? $values['kind'] : null;
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->groupName = array_key_exists('group_name', $values) ? $values['group_name'] : null;
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->claimOperator = array_key_exists('claim_operator', $values) ? $values['claim_operator'] : null;
        $this->claimValue = array_key_exists('claim_value', $values) ? $values['claim_value'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'kind' => $this->kind,
            'user_id' => $this->userId,
            'group_name' => $this->groupName,
            'claim_type' => $this->claimType,
            'claim_operator' => $this->claimOperator,
            'claim_value' => $this->claimValue,
        );
    }
}

class AppAccessPolicy
{
    /** @var mixed */
    public $id;

    /** @var mixed */
    public $name;

    /** @var mixed */
    public $mode;

    /** @var mixed */
    public $patterns;

    /** @var mixed */
    public $message;

    /** @var mixed */
    public $targets;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->id = array_key_exists('id', $values) ? $values['id'] : null;
        $this->name = array_key_exists('name', $values) ? $values['name'] : null;
        $this->mode = array_key_exists('mode', $values) ? $values['mode'] : null;
        $this->patterns = array_key_exists('patterns', $values) ? $values['patterns'] : null;
        $this->message = array_key_exists('message', $values) ? $values['message'] : null;
        $this->targets = array_key_exists('targets', $values) ? $values['targets'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'id' => $this->id,
            'name' => $this->name,
            'mode' => $this->mode,
            'patterns' => $this->patterns,
            'message' => $this->message,
            'targets' => $this->targets,
        );
    }
}

class ListAppAccessPoliciesResponse
{
    /** @var mixed */
    public $policies;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->policies = array_key_exists('policies', $values) ? $values['policies'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'policies' => $this->policies,
        );
    }
}

class SetAppAccessPolicyRequest
{
    /** @var mixed */
    public $id;

    /** @var mixed */
    public $name;

    /** @var mixed */
    public $mode;

    /** @var mixed */
    public $patterns;

    /** @var mixed */
    public $message;

    /** @var mixed */
    public $targets;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->id = array_key_exists('id', $values) ? $values['id'] : null;
        $this->name = array_key_exists('name', $values) ? $values['name'] : null;
        $this->mode = array_key_exists('mode', $values) ? $values['mode'] : null;
        $this->patterns = array_key_exists('patterns', $values) ? $values['patterns'] : null;
        $this->message = array_key_exists('message', $values) ? $values['message'] : null;
        $this->targets = array_key_exists('targets', $values) ? $values['targets'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'id' => $this->id,
            'name' => $this->name,
            'mode' => $this->mode,
            'patterns' => $this->patterns,
            'message' => $this->message,
            'targets' => $this->targets,
        );
    }
}

class SetAppAccessPolicyResponse
{
    /** @var mixed */
    public $policy;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->policy = array_key_exists('policy', $values) ? $values['policy'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'policy' => $this->policy,
        );
    }
}

class RemoveAppAccessPolicyRequest
{
    /** @var mixed */
    public $id;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->id = array_key_exists('id', $values) ? $values['id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'id' => $this->id,
        );
    }
}

class RemoveAppAccessPolicyResponse
{
    /** @var mixed */
    public $success;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->success = array_key_exists('success', $values) ? $values['success'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'success' => $this->success,
        );
    }
}

class PreviewAppAccessRequest
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $domain;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->domain = array_key_exists('domain', $values) ? $values['domain'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'domain' => $this->domain,
        );
    }
}

class PreviewAppAccessResponse
{
    /** @var mixed */
    public $allowed;

    /** @var mixed */
    public $appliedPolicies;

    /** @var mixed */
    public $blockingPolicies;

    /** @var mixed */
    public $messages;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->allowed = array_key_exists('allowed', $values) ? $values['allowed'] : null;
        $this->appliedPolicies = array_key_exists('applied_policies', $values) ? $values['applied_policies'] : null;
        $this->blockingPolicies = array_key_exists('blocking_policies', $values) ? $values['blocking_policies'] : null;
        $this->messages = array_key_exists('messages', $values) ? $values['messages'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'allowed' => $this->allowed,
            'applied_policies' => $this->appliedPolicies,
            'blocking_policies' => $this->blockingPolicies,
            'messages' => $this->messages,
        );
    }
}

class AppAccessDenial
{
    /** @var mixed */
    public $domain;

    /** @var mixed */
    public $messages;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->domain = array_key_exists('domain', $values) ? $values['domain'] : null;
        $this->messages = array_key_exists('messages', $values) ? $values['messages'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'domain' => $this->domain,
            'messages' => $this->messages,
        );
    }
}

class PurgeLocalRpTicketsRequest
{
    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
        );
    }
}

class PurgeLocalRpTicketsResponse
{
    /** @var mixed */
    public $purgedCount;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->purgedCount = array_key_exists('purged_count', $values) ? $values['purged_count'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'purged_count' => $this->purgedCount,
        );
    }
}

class TranslationsRequest
{
    /** @var mixed */
    public $locale;

    /** @var mixed */
    public $acceptLanguage;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->locale = array_key_exists('locale', $values) ? $values['locale'] : null;
        $this->acceptLanguage = array_key_exists('accept_language', $values) ? $values['accept_language'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'locale' => $this->locale,
            'accept_language' => $this->acceptLanguage,
        );
    }
}

class TranslationsResponse
{
    /** @var mixed */
    public $locale;

    /** @var mixed */
    public $availableLocales;

    /** @var mixed */
    public $messages;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->locale = array_key_exists('locale', $values) ? $values['locale'] : null;
        $this->availableLocales = array_key_exists('available_locales', $values) ? $values['available_locales'] : null;
        $this->messages = array_key_exists('messages', $values) ? $values['messages'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'locale' => $this->locale,
            'available_locales' => $this->availableLocales,
            'messages' => $this->messages,
        );
    }
}

class ListLocalesResponse
{
    /** @var mixed */
    public $availableLocales;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->availableLocales = array_key_exists('available_locales', $values) ? $values['available_locales'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'available_locales' => $this->availableLocales,
        );
    }
}

class ApplicationKeySignature
{
    /** @var mixed */
    public $signedByKeyId;

    /** @var mixed */
    public $signature;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signedByKeyId = array_key_exists('signed_by_key_id', $values) ? $values['signed_by_key_id'] : null;
        $this->signature = array_key_exists('signature', $values) ? $values['signature'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signed_by_key_id' => $this->signedByKeyId,
            'signature' => $this->signature,
        );
    }
}

class ApplicationKeyAttestation
{
    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $applicationId;

    /** @var mixed */
    public $instanceId;

    /** @var mixed */
    public $keyId;

    /** @var mixed */
    public $keyUsage;

    /** @var mixed */
    public $algorithm;

    /** @var mixed */
    public $publicKey;

    /** @var mixed */
    public $fingerprint;

    /** @var mixed */
    public $keyCreatedAt;

    /** @var mixed */
    public $keyExpiresAt;

    /** @var mixed */
    public $attestedAt;

    /** @var mixed */
    public $attestationExpiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
        $this->instanceId = array_key_exists('instance_id', $values) ? $values['instance_id'] : null;
        $this->keyId = array_key_exists('key_id', $values) ? $values['key_id'] : null;
        $this->keyUsage = array_key_exists('key_usage', $values) ? $values['key_usage'] : null;
        $this->algorithm = array_key_exists('algorithm', $values) ? $values['algorithm'] : null;
        $this->publicKey = array_key_exists('public_key', $values) ? $values['public_key'] : null;
        $this->fingerprint = array_key_exists('fingerprint', $values) ? $values['fingerprint'] : null;
        $this->keyCreatedAt = array_key_exists('key_created_at', $values) ? $values['key_created_at'] : null;
        $this->keyExpiresAt = array_key_exists('key_expires_at', $values) ? $values['key_expires_at'] : null;
        $this->attestedAt = array_key_exists('attested_at', $values) ? $values['attested_at'] : null;
        $this->attestationExpiresAt = array_key_exists('attestation_expires_at', $values) ? $values['attestation_expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_user_id' => $this->subjectUserId,
            'subject_domain' => $this->subjectDomain,
            'application_id' => $this->applicationId,
            'instance_id' => $this->instanceId,
            'key_id' => $this->keyId,
            'key_usage' => $this->keyUsage,
            'algorithm' => $this->algorithm,
            'public_key' => $this->publicKey,
            'fingerprint' => $this->fingerprint,
            'key_created_at' => $this->keyCreatedAt,
            'key_expires_at' => $this->keyExpiresAt,
            'attested_at' => $this->attestedAt,
            'attestation_expires_at' => $this->attestationExpiresAt,
        );
    }
}

class SignedApplicationKeyAttestation
{
    /** @var mixed */
    public $attestation;

    /** @var mixed */
    public $signatures;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->attestation = array_key_exists('attestation', $values) ? $values['attestation'] : null;
        $this->signatures = array_key_exists('signatures', $values) ? $values['signatures'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'attestation' => $this->attestation,
            'signatures' => $this->signatures,
        );
    }
}

class ApplicationKeyAddition
{
    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $applicationId;

    /** @var mixed */
    public $instanceId;

    /** @var mixed */
    public $keyId;

    /** @var mixed */
    public $keyUsage;

    /** @var mixed */
    public $algorithm;

    /** @var mixed */
    public $publicKey;

    /** @var mixed */
    public $fingerprint;

    /** @var mixed */
    public $requestedKeyLifetimeSeconds;

    /** @var mixed */
    public $challengeId;

    /** @var mixed */
    public $challenge;

    /** @var mixed */
    public $requestedAt;

    /** @var mixed */
    public $expiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
        $this->instanceId = array_key_exists('instance_id', $values) ? $values['instance_id'] : null;
        $this->keyId = array_key_exists('key_id', $values) ? $values['key_id'] : null;
        $this->keyUsage = array_key_exists('key_usage', $values) ? $values['key_usage'] : null;
        $this->algorithm = array_key_exists('algorithm', $values) ? $values['algorithm'] : null;
        $this->publicKey = array_key_exists('public_key', $values) ? $values['public_key'] : null;
        $this->fingerprint = array_key_exists('fingerprint', $values) ? $values['fingerprint'] : null;
        $this->requestedKeyLifetimeSeconds = array_key_exists('requested_key_lifetime_seconds', $values) ? $values['requested_key_lifetime_seconds'] : null;
        $this->challengeId = array_key_exists('challenge_id', $values) ? $values['challenge_id'] : null;
        $this->challenge = array_key_exists('challenge', $values) ? $values['challenge'] : null;
        $this->requestedAt = array_key_exists('requested_at', $values) ? $values['requested_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_user_id' => $this->subjectUserId,
            'subject_domain' => $this->subjectDomain,
            'application_id' => $this->applicationId,
            'instance_id' => $this->instanceId,
            'key_id' => $this->keyId,
            'key_usage' => $this->keyUsage,
            'algorithm' => $this->algorithm,
            'public_key' => $this->publicKey,
            'fingerprint' => $this->fingerprint,
            'requested_key_lifetime_seconds' => $this->requestedKeyLifetimeSeconds,
            'challenge_id' => $this->challengeId,
            'challenge' => $this->challenge,
            'requested_at' => $this->requestedAt,
            'expires_at' => $this->expiresAt,
        );
    }
}

class SignedApplicationKeyAddition
{
    /** @var mixed */
    public $addition;

    /** @var mixed */
    public $signatures;

    /** @var mixed */
    public $possessionProof;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->addition = array_key_exists('addition', $values) ? $values['addition'] : null;
        $this->signatures = array_key_exists('signatures', $values) ? $values['signatures'] : null;
        $this->possessionProof = array_key_exists('possession_proof', $values) ? $values['possession_proof'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'addition' => $this->addition,
            'signatures' => $this->signatures,
            'possession_proof' => $this->possessionProof,
        );
    }
}

class ApplicationKeyRenewal
{
    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $applicationId;

    /** @var mixed */
    public $instanceId;

    /** @var mixed */
    public $keyId;

    /** @var mixed */
    public $challengeId;

    /** @var mixed */
    public $challenge;

    /** @var mixed */
    public $requestedAt;

    /** @var mixed */
    public $expiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
        $this->instanceId = array_key_exists('instance_id', $values) ? $values['instance_id'] : null;
        $this->keyId = array_key_exists('key_id', $values) ? $values['key_id'] : null;
        $this->challengeId = array_key_exists('challenge_id', $values) ? $values['challenge_id'] : null;
        $this->challenge = array_key_exists('challenge', $values) ? $values['challenge'] : null;
        $this->requestedAt = array_key_exists('requested_at', $values) ? $values['requested_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_user_id' => $this->subjectUserId,
            'subject_domain' => $this->subjectDomain,
            'application_id' => $this->applicationId,
            'instance_id' => $this->instanceId,
            'key_id' => $this->keyId,
            'challenge_id' => $this->challengeId,
            'challenge' => $this->challenge,
            'requested_at' => $this->requestedAt,
            'expires_at' => $this->expiresAt,
        );
    }
}

class SignedApplicationKeyRenewal
{
    /** @var mixed */
    public $renewal;

    /** @var mixed */
    public $signatures;

    /** @var mixed */
    public $possessionProof;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->renewal = array_key_exists('renewal', $values) ? $values['renewal'] : null;
        $this->signatures = array_key_exists('signatures', $values) ? $values['signatures'] : null;
        $this->possessionProof = array_key_exists('possession_proof', $values) ? $values['possession_proof'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'renewal' => $this->renewal,
            'signatures' => $this->signatures,
            'possession_proof' => $this->possessionProof,
        );
    }
}

class ApplicationKeyRevocation
{
    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $applicationId;

    /** @var mixed */
    public $instanceId;

    /** @var mixed */
    public $targetKeyId;

    /** @var mixed */
    public $targetFingerprint;

    /** @var mixed */
    public $revokedAt;

    /** @var mixed */
    public $signatures;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
        $this->instanceId = array_key_exists('instance_id', $values) ? $values['instance_id'] : null;
        $this->targetKeyId = array_key_exists('target_key_id', $values) ? $values['target_key_id'] : null;
        $this->targetFingerprint = array_key_exists('target_fingerprint', $values) ? $values['target_fingerprint'] : null;
        $this->revokedAt = array_key_exists('revoked_at', $values) ? $values['revoked_at'] : null;
        $this->signatures = array_key_exists('signatures', $values) ? $values['signatures'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_user_id' => $this->subjectUserId,
            'subject_domain' => $this->subjectDomain,
            'application_id' => $this->applicationId,
            'instance_id' => $this->instanceId,
            'target_key_id' => $this->targetKeyId,
            'target_fingerprint' => $this->targetFingerprint,
            'revoked_at' => $this->revokedAt,
            'signatures' => $this->signatures,
        );
    }
}

class StartApplicationKeyChallengeRequest
{
    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $applicationId;

    /** @var mixed */
    public $instanceId;

    /** @var mixed */
    public $purpose;

    /** @var mixed */
    public $keyUsage;

    /** @var mixed */
    public $algorithm;

    /** @var mixed */
    public $publicKey;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
        $this->instanceId = array_key_exists('instance_id', $values) ? $values['instance_id'] : null;
        $this->purpose = array_key_exists('purpose', $values) ? $values['purpose'] : null;
        $this->keyUsage = array_key_exists('key_usage', $values) ? $values['key_usage'] : null;
        $this->algorithm = array_key_exists('algorithm', $values) ? $values['algorithm'] : null;
        $this->publicKey = array_key_exists('public_key', $values) ? $values['public_key'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_user_id' => $this->subjectUserId,
            'application_id' => $this->applicationId,
            'instance_id' => $this->instanceId,
            'purpose' => $this->purpose,
            'key_usage' => $this->keyUsage,
            'algorithm' => $this->algorithm,
            'public_key' => $this->publicKey,
        );
    }
}

class StartApplicationKeyChallengeResponse
{
    /** @var mixed */
    public $challengeId;

    /** @var mixed */
    public $challenge;

    /** @var mixed */
    public $sealedChallenge;

    /** @var mixed */
    public $expiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->challengeId = array_key_exists('challenge_id', $values) ? $values['challenge_id'] : null;
        $this->challenge = array_key_exists('challenge', $values) ? $values['challenge'] : null;
        $this->sealedChallenge = array_key_exists('sealed_challenge', $values) ? $values['sealed_challenge'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'challenge_id' => $this->challengeId,
            'challenge' => $this->challenge,
            'sealed_challenge' => $this->sealedChallenge,
            'expires_at' => $this->expiresAt,
        );
    }
}

class AddApplicationKeyRequest
{
    /** @var mixed */
    public $request;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->request = array_key_exists('request', $values) ? $values['request'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'request' => $this->request,
        );
    }
}

class AddApplicationKeyResponse
{
    /** @var mixed */
    public $attestation;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->attestation = array_key_exists('attestation', $values) ? $values['attestation'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'attestation' => $this->attestation,
        );
    }
}

class RenewApplicationKeyAttestationRequest
{
    /** @var mixed */
    public $request;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->request = array_key_exists('request', $values) ? $values['request'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'request' => $this->request,
        );
    }
}

class RenewApplicationKeyAttestationResponse
{
    /** @var mixed */
    public $attestation;

    /** @var mixed */
    public $signed;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->attestation = array_key_exists('attestation', $values) ? $values['attestation'] : null;
        $this->signed = array_key_exists('signed', $values) ? $values['signed'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'attestation' => $this->attestation,
            'signed' => $this->signed,
        );
    }
}

class RevokeApplicationKeyRequest
{
    /** @var mixed */
    public $revocation;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->revocation = array_key_exists('revocation', $values) ? $values['revocation'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'revocation' => $this->revocation,
        );
    }
}

class RevokeApplicationKeyResponse
{
    /** @var mixed */
    public $revokedAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->revokedAt = array_key_exists('revoked_at', $values) ? $values['revoked_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'revoked_at' => $this->revokedAt,
        );
    }
}

class EnrollApplicationInstanceRequest
{
    /** @var mixed */
    public $applicationId;

    /** @var mixed */
    public $instanceId;

    /** @var mixed */
    public $keys;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
        $this->instanceId = array_key_exists('instance_id', $values) ? $values['instance_id'] : null;
        $this->keys = array_key_exists('keys', $values) ? $values['keys'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'application_id' => $this->applicationId,
            'instance_id' => $this->instanceId,
            'keys' => $this->keys,
        );
    }
}

class EnrollApplicationInstanceResponse
{
    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $applicationId;

    /** @var mixed */
    public $instanceId;

    /** @var mixed */
    public $attestations;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
        $this->instanceId = array_key_exists('instance_id', $values) ? $values['instance_id'] : null;
        $this->attestations = array_key_exists('attestations', $values) ? $values['attestations'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_user_id' => $this->subjectUserId,
            'subject_domain' => $this->subjectDomain,
            'application_id' => $this->applicationId,
            'instance_id' => $this->instanceId,
            'attestations' => $this->attestations,
        );
    }
}

class GetApplicationKeysRequest
{
    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $applicationId;

    /** @var mixed */
    public $instanceId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
        $this->instanceId = array_key_exists('instance_id', $values) ? $values['instance_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_user_id' => $this->subjectUserId,
            'application_id' => $this->applicationId,
            'instance_id' => $this->instanceId,
        );
    }
}

class GetApplicationKeysResponse
{
    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $applicationId;

    /** @var mixed */
    public $instanceId;

    /** @var mixed */
    public $keys;

    /** @var mixed */
    public $revocations;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
        $this->instanceId = array_key_exists('instance_id', $values) ? $values['instance_id'] : null;
        $this->keys = array_key_exists('keys', $values) ? $values['keys'] : null;
        $this->revocations = array_key_exists('revocations', $values) ? $values['revocations'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_user_id' => $this->subjectUserId,
            'subject_domain' => $this->subjectDomain,
            'application_id' => $this->applicationId,
            'instance_id' => $this->instanceId,
            'keys' => $this->keys,
            'revocations' => $this->revocations,
        );
    }
}

class RpResolveDomainKeysRequest
{
    /** @var mixed */
    public $domain;

    /** @var mixed */
    public $maxCacheAgeSeconds;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->domain = array_key_exists('domain', $values) ? $values['domain'] : null;
        $this->maxCacheAgeSeconds = array_key_exists('max_cache_age_seconds', $values) ? $values['max_cache_age_seconds'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'domain' => $this->domain,
            'max_cache_age_seconds' => $this->maxCacheAgeSeconds,
        );
    }
}

class RpResolveDomainKeysResponse
{
    /** @var mixed */
    public $domain;

    /** @var mixed */
    public $keys;

    /** @var mixed */
    public $revocations;

    /** @var mixed */
    public $fetchedAt;

    /** @var mixed */
    public $revocationsCheckedAt;

    /** @var mixed */
    public $cacheStatus;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->domain = array_key_exists('domain', $values) ? $values['domain'] : null;
        $this->keys = array_key_exists('keys', $values) ? $values['keys'] : null;
        $this->revocations = array_key_exists('revocations', $values) ? $values['revocations'] : null;
        $this->fetchedAt = array_key_exists('fetched_at', $values) ? $values['fetched_at'] : null;
        $this->revocationsCheckedAt = array_key_exists('revocations_checked_at', $values) ? $values['revocations_checked_at'] : null;
        $this->cacheStatus = array_key_exists('cache_status', $values) ? $values['cache_status'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'domain' => $this->domain,
            'keys' => $this->keys,
            'revocations' => $this->revocations,
            'fetched_at' => $this->fetchedAt,
            'revocations_checked_at' => $this->revocationsCheckedAt,
            'cache_status' => $this->cacheStatus,
        );
    }
}

class RpResolveApplicationKeysRequest
{
    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $applicationId;

    /** @var mixed */
    public $instanceId;

    /** @var mixed */
    public $maxCacheAgeSeconds;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
        $this->instanceId = array_key_exists('instance_id', $values) ? $values['instance_id'] : null;
        $this->maxCacheAgeSeconds = array_key_exists('max_cache_age_seconds', $values) ? $values['max_cache_age_seconds'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_user_id' => $this->subjectUserId,
            'subject_domain' => $this->subjectDomain,
            'application_id' => $this->applicationId,
            'instance_id' => $this->instanceId,
            'max_cache_age_seconds' => $this->maxCacheAgeSeconds,
        );
    }
}

class RpResolveApplicationKeysResponse
{
    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $applicationId;

    /** @var mixed */
    public $instanceId;

    /** @var mixed */
    public $applicationKeys;

    /** @var mixed */
    public $applicationKeyRevocations;

    /** @var mixed */
    public $homeDomainKeys;

    /** @var mixed */
    public $homeDomainKeyRevocations;

    /** @var mixed */
    public $fetchedAt;

    /** @var mixed */
    public $revocationsCheckedAt;

    /** @var mixed */
    public $cacheStatus;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
        $this->instanceId = array_key_exists('instance_id', $values) ? $values['instance_id'] : null;
        $this->applicationKeys = array_key_exists('application_keys', $values) ? $values['application_keys'] : null;
        $this->applicationKeyRevocations = array_key_exists('application_key_revocations', $values) ? $values['application_key_revocations'] : null;
        $this->homeDomainKeys = array_key_exists('home_domain_keys', $values) ? $values['home_domain_keys'] : null;
        $this->homeDomainKeyRevocations = array_key_exists('home_domain_key_revocations', $values) ? $values['home_domain_key_revocations'] : null;
        $this->fetchedAt = array_key_exists('fetched_at', $values) ? $values['fetched_at'] : null;
        $this->revocationsCheckedAt = array_key_exists('revocations_checked_at', $values) ? $values['revocations_checked_at'] : null;
        $this->cacheStatus = array_key_exists('cache_status', $values) ? $values['cache_status'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_user_id' => $this->subjectUserId,
            'subject_domain' => $this->subjectDomain,
            'application_id' => $this->applicationId,
            'instance_id' => $this->instanceId,
            'application_keys' => $this->applicationKeys,
            'application_key_revocations' => $this->applicationKeyRevocations,
            'home_domain_keys' => $this->homeDomainKeys,
            'home_domain_key_revocations' => $this->homeDomainKeyRevocations,
            'fetched_at' => $this->fetchedAt,
            'revocations_checked_at' => $this->revocationsCheckedAt,
            'cache_status' => $this->cacheStatus,
        );
    }
}

class ApplicationRef
{
    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $applicationId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_user_id' => $this->subjectUserId,
            'subject_domain' => $this->subjectDomain,
            'application_id' => $this->applicationId,
        );
    }
}

class GranteeRef
{
    /** @var mixed */
    public $application;

    /** @var mixed */
    public $localRpDescriptorFingerprint;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->application = array_key_exists('application', $values) ? $values['application'] : null;
        $this->localRpDescriptorFingerprint = array_key_exists('local_rp_descriptor_fingerprint', $values) ? $values['local_rp_descriptor_fingerprint'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'application' => $this->application,
            'local_rp_descriptor_fingerprint' => $this->localRpDescriptorFingerprint,
        );
    }
}

class GranteeProof
{
    /** @var mixed */
    public $applicationInstanceId;

    /** @var mixed */
    public $localRpDescriptor;

    /** @var mixed */
    public $signature;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->applicationInstanceId = array_key_exists('application_instance_id', $values) ? $values['application_instance_id'] : null;
        $this->localRpDescriptor = array_key_exists('local_rp_descriptor', $values) ? $values['local_rp_descriptor'] : null;
        $this->signature = array_key_exists('signature', $values) ? $values['signature'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'application_instance_id' => $this->applicationInstanceId,
            'local_rp_descriptor' => $this->localRpDescriptor,
            'signature' => $this->signature,
        );
    }
}

class ActAsScopeEntry
{
    /** @var mixed */
    public $scope;

    /** @var mixed */
    public $description;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->scope = array_key_exists('scope', $values) ? $values['scope'] : null;
        $this->description = array_key_exists('description', $values) ? $values['description'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'scope' => $this->scope,
            'description' => $this->description,
        );
    }
}

class ActAsScopeSet
{
    /** @var mixed */
    public $audience;

    /** @var mixed */
    public $grantee;

    /** @var mixed */
    public $entries;

    /** @var mixed */
    public $language;

    /** @var mixed */
    public $audienceHandleClaim;

    /** @var mixed */
    public $issuedAt;

    /** @var mixed */
    public $expiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->audience = array_key_exists('audience', $values) ? $values['audience'] : null;
        $this->grantee = array_key_exists('grantee', $values) ? $values['grantee'] : null;
        $this->entries = array_key_exists('entries', $values) ? $values['entries'] : null;
        $this->language = array_key_exists('language', $values) ? $values['language'] : null;
        $this->audienceHandleClaim = array_key_exists('audience_handle_claim', $values) ? $values['audience_handle_claim'] : null;
        $this->issuedAt = array_key_exists('issued_at', $values) ? $values['issued_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'audience' => $this->audience,
            'grantee' => $this->grantee,
            'entries' => $this->entries,
            'language' => $this->language,
            'audience_handle_claim' => $this->audienceHandleClaim,
            'issued_at' => $this->issuedAt,
            'expires_at' => $this->expiresAt,
        );
    }
}

class SignedActAsScopeSet
{
    /** @var mixed */
    public $scopeSet;

    /** @var mixed */
    public $signerInstanceId;

    /** @var mixed */
    public $signatures;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->scopeSet = array_key_exists('scope_set', $values) ? $values['scope_set'] : null;
        $this->signerInstanceId = array_key_exists('signer_instance_id', $values) ? $values['signer_instance_id'] : null;
        $this->signatures = array_key_exists('signatures', $values) ? $values['signatures'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'scope_set' => $this->scopeSet,
            'signer_instance_id' => $this->signerInstanceId,
            'signatures' => $this->signatures,
        );
    }
}

class ActAsScopeSetRequest
{
    /** @var mixed */
    public $grantee;

    /** @var mixed */
    public $scope;

    /** @var mixed */
    public $localePreferences;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->grantee = array_key_exists('grantee', $values) ? $values['grantee'] : null;
        $this->scope = array_key_exists('scope', $values) ? $values['scope'] : null;
        $this->localePreferences = array_key_exists('locale_preferences', $values) ? $values['locale_preferences'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'grantee' => $this->grantee,
            'scope' => $this->scope,
            'locale_preferences' => $this->localePreferences,
        );
    }
}

class ActAsGrant
{
    /** @var mixed */
    public $grantId;

    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $grantee;

    /** @var mixed */
    public $audience;

    /** @var mixed */
    public $scopeSet;

    /** @var mixed */
    public $approvedScope;

    /** @var mixed */
    public $issuedAt;

    /** @var mixed */
    public $expiresAt;

    /** @var mixed */
    public $seriesIssuedAt;

    /** @var mixed */
    public $renewableUntil;

    /** @var mixed */
    public $deviceFingerprint;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->grantId = array_key_exists('grant_id', $values) ? $values['grant_id'] : null;
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->grantee = array_key_exists('grantee', $values) ? $values['grantee'] : null;
        $this->audience = array_key_exists('audience', $values) ? $values['audience'] : null;
        $this->scopeSet = array_key_exists('scope_set', $values) ? $values['scope_set'] : null;
        $this->approvedScope = array_key_exists('approved_scope', $values) ? $values['approved_scope'] : null;
        $this->issuedAt = array_key_exists('issued_at', $values) ? $values['issued_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
        $this->seriesIssuedAt = array_key_exists('series_issued_at', $values) ? $values['series_issued_at'] : null;
        $this->renewableUntil = array_key_exists('renewable_until', $values) ? $values['renewable_until'] : null;
        $this->deviceFingerprint = array_key_exists('device_fingerprint', $values) ? $values['device_fingerprint'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'grant_id' => $this->grantId,
            'user_id' => $this->userId,
            'subject_domain' => $this->subjectDomain,
            'grantee' => $this->grantee,
            'audience' => $this->audience,
            'scope_set' => $this->scopeSet,
            'approved_scope' => $this->approvedScope,
            'issued_at' => $this->issuedAt,
            'expires_at' => $this->expiresAt,
            'series_issued_at' => $this->seriesIssuedAt,
            'renewable_until' => $this->renewableUntil,
            'device_fingerprint' => $this->deviceFingerprint,
        );
    }
}

class SignedActAsGrant
{
    /** @var mixed */
    public $grant;

    /** @var mixed */
    public $signatures;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->grant = array_key_exists('grant', $values) ? $values['grant'] : null;
        $this->signatures = array_key_exists('signatures', $values) ? $values['signatures'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'grant' => $this->grant,
            'signatures' => $this->signatures,
        );
    }
}

class ActAsGrantRequest
{
    /** @var mixed */
    public $grantee;

    /** @var mixed */
    public $scopeSet;

    /** @var mixed */
    public $requestedLifetimeSeconds;

    /** @var mixed */
    public $requestedRenewalWindowSeconds;

    /** @var mixed */
    public $granteeHandleClaim;

    /** @var mixed */
    public $callbackUrl;

    /** @var mixed */
    public $nonce;

    /** @var mixed */
    public $requestedAt;

    /** @var mixed */
    public $expiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->grantee = array_key_exists('grantee', $values) ? $values['grantee'] : null;
        $this->scopeSet = array_key_exists('scope_set', $values) ? $values['scope_set'] : null;
        $this->requestedLifetimeSeconds = array_key_exists('requested_lifetime_seconds', $values) ? $values['requested_lifetime_seconds'] : null;
        $this->requestedRenewalWindowSeconds = array_key_exists('requested_renewal_window_seconds', $values) ? $values['requested_renewal_window_seconds'] : null;
        $this->granteeHandleClaim = array_key_exists('grantee_handle_claim', $values) ? $values['grantee_handle_claim'] : null;
        $this->callbackUrl = array_key_exists('callback_url', $values) ? $values['callback_url'] : null;
        $this->nonce = array_key_exists('nonce', $values) ? $values['nonce'] : null;
        $this->requestedAt = array_key_exists('requested_at', $values) ? $values['requested_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'grantee' => $this->grantee,
            'scope_set' => $this->scopeSet,
            'requested_lifetime_seconds' => $this->requestedLifetimeSeconds,
            'requested_renewal_window_seconds' => $this->requestedRenewalWindowSeconds,
            'grantee_handle_claim' => $this->granteeHandleClaim,
            'callback_url' => $this->callbackUrl,
            'nonce' => $this->nonce,
            'requested_at' => $this->requestedAt,
            'expires_at' => $this->expiresAt,
        );
    }
}

class SignedActAsGrantRequest
{
    /** @var mixed */
    public $request;

    /** @var mixed */
    public $proof;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->request = array_key_exists('request', $values) ? $values['request'] : null;
        $this->proof = array_key_exists('proof', $values) ? $values['proof'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'request' => $this->request,
            'proof' => $this->proof,
        );
    }
}

class ActAsRefreshRequest
{
    /** @var mixed */
    public $grantId;

    /** @var mixed */
    public $grantee;

    /** @var mixed */
    public $requestedAt;

    /** @var mixed */
    public $expiresAt;

    /** @var mixed */
    public $nonce;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->grantId = array_key_exists('grant_id', $values) ? $values['grant_id'] : null;
        $this->grantee = array_key_exists('grantee', $values) ? $values['grantee'] : null;
        $this->requestedAt = array_key_exists('requested_at', $values) ? $values['requested_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
        $this->nonce = array_key_exists('nonce', $values) ? $values['nonce'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'grant_id' => $this->grantId,
            'grantee' => $this->grantee,
            'requested_at' => $this->requestedAt,
            'expires_at' => $this->expiresAt,
            'nonce' => $this->nonce,
        );
    }
}

class SignedActAsRefreshRequest
{
    /** @var mixed */
    public $request;

    /** @var mixed */
    public $proof;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->request = array_key_exists('request', $values) ? $values['request'] : null;
        $this->proof = array_key_exists('proof', $values) ? $values['proof'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'request' => $this->request,
            'proof' => $this->proof,
        );
    }
}

class RefreshActAsGrantRequest
{
    /** @var mixed */
    public $request;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->request = array_key_exists('request', $values) ? $values['request'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'request' => $this->request,
        );
    }
}

class RefreshActAsGrantResponse
{
    /** @var mixed */
    public $grant;

    /** @var mixed */
    public $signed;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->grant = array_key_exists('grant', $values) ? $values['grant'] : null;
        $this->signed = array_key_exists('signed', $values) ? $values['signed'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'grant' => $this->grant,
            'signed' => $this->signed,
        );
    }
}

class ActAsPresentation
{
    /** @var mixed */
    public $grantHash;

    /** @var mixed */
    public $audience;

    /** @var mixed */
    public $requestDigest;

    /** @var mixed */
    public $presentedAt;

    /** @var mixed */
    public $nonce;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->grantHash = array_key_exists('grant_hash', $values) ? $values['grant_hash'] : null;
        $this->audience = array_key_exists('audience', $values) ? $values['audience'] : null;
        $this->requestDigest = array_key_exists('request_digest', $values) ? $values['request_digest'] : null;
        $this->presentedAt = array_key_exists('presented_at', $values) ? $values['presented_at'] : null;
        $this->nonce = array_key_exists('nonce', $values) ? $values['nonce'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'grant_hash' => $this->grantHash,
            'audience' => $this->audience,
            'request_digest' => $this->requestDigest,
            'presented_at' => $this->presentedAt,
            'nonce' => $this->nonce,
        );
    }
}

class SignedActAsPresentation
{
    /** @var mixed */
    public $presentation;

    /** @var mixed */
    public $proof;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->presentation = array_key_exists('presentation', $values) ? $values['presentation'] : null;
        $this->proof = array_key_exists('proof', $values) ? $values['proof'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'presentation' => $this->presentation,
            'proof' => $this->proof,
        );
    }
}

class ActAsCredential
{
    /** @var mixed */
    public $grant;

    /** @var mixed */
    public $presentation;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->grant = array_key_exists('grant', $values) ? $values['grant'] : null;
        $this->presentation = array_key_exists('presentation', $values) ? $values['presentation'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'grant' => $this->grant,
            'presentation' => $this->presentation,
        );
    }
}

class ActAsGrantRevocation
{
    /** @var mixed */
    public $grantId;

    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $revokedAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->grantId = array_key_exists('grant_id', $values) ? $values['grant_id'] : null;
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->revokedAt = array_key_exists('revoked_at', $values) ? $values['revoked_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'grant_id' => $this->grantId,
            'user_id' => $this->userId,
            'subject_domain' => $this->subjectDomain,
            'revoked_at' => $this->revokedAt,
        );
    }
}

class SignedActAsGrantRevocation
{
    /** @var mixed */
    public $revocation;

    /** @var mixed */
    public $signatures;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->revocation = array_key_exists('revocation', $values) ? $values['revocation'] : null;
        $this->signatures = array_key_exists('signatures', $values) ? $values['signatures'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'revocation' => $this->revocation,
            'signatures' => $this->signatures,
        );
    }
}

class GetActAsGrantRevocationsRequest
{
    /** @var mixed */
    public $grantIds;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->grantIds = array_key_exists('grant_ids', $values) ? $values['grant_ids'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'grant_ids' => $this->grantIds,
        );
    }
}

class GetActAsGrantRevocationsResponse
{
    /** @var mixed */
    public $revocations;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->revocations = array_key_exists('revocations', $values) ? $values['revocations'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'revocations' => $this->revocations,
        );
    }
}

class RpActAsRefreshRequest
{
    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $request;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->request = array_key_exists('request', $values) ? $values['request'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_domain' => $this->subjectDomain,
            'request' => $this->request,
        );
    }
}

class RpResolveActAsRevocationsRequest
{
    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $grantIds;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->grantIds = array_key_exists('grant_ids', $values) ? $values['grant_ids'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_domain' => $this->subjectDomain,
            'grant_ids' => $this->grantIds,
        );
    }
}

class BrowserActAsInspectRequest
{
    /** @var mixed */
    public $signedRequest;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signedRequest = array_key_exists('signed_request', $values) ? $values['signed_request'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signed_request' => $this->signedRequest,
        );
    }
}

class BrowserActAsScopeEntry
{
    /** @var mixed */
    public $scope;

    /** @var mixed */
    public $description;

    /** @var mixed */
    public $removedByPolicy;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->scope = array_key_exists('scope', $values) ? $values['scope'] : null;
        $this->description = array_key_exists('description', $values) ? $values['description'] : null;
        $this->removedByPolicy = array_key_exists('removed_by_policy', $values) ? $values['removed_by_policy'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'scope' => $this->scope,
            'description' => $this->description,
            'removed_by_policy' => $this->removedByPolicy,
        );
    }
}

class BrowserActAsParty
{
    /** @var mixed */
    public $domain;

    /** @var mixed */
    public $applicationId;

    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $handle;

    /** @var mixed */
    public $localRpName;

    /** @var mixed */
    public $localRpFingerprint;

    /** @var mixed */
    public $ownDomain;

    /** @var mixed */
    public $userHasHistory;

    /** @var mixed */
    public $domainKeyPinned;

    /** @var mixed */
    public $operatorTrusted;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->domain = array_key_exists('domain', $values) ? $values['domain'] : null;
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->handle = array_key_exists('handle', $values) ? $values['handle'] : null;
        $this->localRpName = array_key_exists('local_rp_name', $values) ? $values['local_rp_name'] : null;
        $this->localRpFingerprint = array_key_exists('local_rp_fingerprint', $values) ? $values['local_rp_fingerprint'] : null;
        $this->ownDomain = array_key_exists('own_domain', $values) ? $values['own_domain'] : null;
        $this->userHasHistory = array_key_exists('user_has_history', $values) ? $values['user_has_history'] : null;
        $this->domainKeyPinned = array_key_exists('domain_key_pinned', $values) ? $values['domain_key_pinned'] : null;
        $this->operatorTrusted = array_key_exists('operator_trusted', $values) ? $values['operator_trusted'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'domain' => $this->domain,
            'application_id' => $this->applicationId,
            'subject_user_id' => $this->subjectUserId,
            'handle' => $this->handle,
            'local_rp_name' => $this->localRpName,
            'local_rp_fingerprint' => $this->localRpFingerprint,
            'own_domain' => $this->ownDomain,
            'user_has_history' => $this->userHasHistory,
            'domain_key_pinned' => $this->domainKeyPinned,
            'operator_trusted' => $this->operatorTrusted,
        );
    }
}

class BrowserActAsInspectResponse
{
    /** @var mixed */
    public $grantee;

    /** @var mixed */
    public $granteeParty;

    /** @var mixed */
    public $audience;

    /** @var mixed */
    public $audienceParty;

    /** @var mixed */
    public $entries;

    /** @var mixed */
    public $language;

    /** @var mixed */
    public $defaultLifetimeSeconds;

    /** @var mixed */
    public $maxLifetimeSeconds;

    /** @var mixed */
    public $defaultRenewalWindowSeconds;

    /** @var mixed */
    public $maxRenewalWindowSeconds;

    /** @var mixed */
    public $accessDenied;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->grantee = array_key_exists('grantee', $values) ? $values['grantee'] : null;
        $this->granteeParty = array_key_exists('grantee_party', $values) ? $values['grantee_party'] : null;
        $this->audience = array_key_exists('audience', $values) ? $values['audience'] : null;
        $this->audienceParty = array_key_exists('audience_party', $values) ? $values['audience_party'] : null;
        $this->entries = array_key_exists('entries', $values) ? $values['entries'] : null;
        $this->language = array_key_exists('language', $values) ? $values['language'] : null;
        $this->defaultLifetimeSeconds = array_key_exists('default_lifetime_seconds', $values) ? $values['default_lifetime_seconds'] : null;
        $this->maxLifetimeSeconds = array_key_exists('max_lifetime_seconds', $values) ? $values['max_lifetime_seconds'] : null;
        $this->defaultRenewalWindowSeconds = array_key_exists('default_renewal_window_seconds', $values) ? $values['default_renewal_window_seconds'] : null;
        $this->maxRenewalWindowSeconds = array_key_exists('max_renewal_window_seconds', $values) ? $values['max_renewal_window_seconds'] : null;
        $this->accessDenied = array_key_exists('access_denied', $values) ? $values['access_denied'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'grantee' => $this->grantee,
            'grantee_party' => $this->granteeParty,
            'audience' => $this->audience,
            'audience_party' => $this->audienceParty,
            'entries' => $this->entries,
            'language' => $this->language,
            'default_lifetime_seconds' => $this->defaultLifetimeSeconds,
            'max_lifetime_seconds' => $this->maxLifetimeSeconds,
            'default_renewal_window_seconds' => $this->defaultRenewalWindowSeconds,
            'max_renewal_window_seconds' => $this->maxRenewalWindowSeconds,
            'access_denied' => $this->accessDenied,
        );
    }
}

class BrowserActAsCompleteRequest
{
    /** @var mixed */
    public $signedRequest;

    /** @var mixed */
    public $approvedScope;

    /** @var mixed */
    public $lifetimeSeconds;

    /** @var mixed */
    public $renewalWindowSeconds;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signedRequest = array_key_exists('signed_request', $values) ? $values['signed_request'] : null;
        $this->approvedScope = array_key_exists('approved_scope', $values) ? $values['approved_scope'] : null;
        $this->lifetimeSeconds = array_key_exists('lifetime_seconds', $values) ? $values['lifetime_seconds'] : null;
        $this->renewalWindowSeconds = array_key_exists('renewal_window_seconds', $values) ? $values['renewal_window_seconds'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signed_request' => $this->signedRequest,
            'approved_scope' => $this->approvedScope,
            'lifetime_seconds' => $this->lifetimeSeconds,
            'renewal_window_seconds' => $this->renewalWindowSeconds,
        );
    }
}

class BrowserActAsCompleteResponse
{
    /** @var mixed */
    public $redirectUrl;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->redirectUrl = array_key_exists('redirect_url', $values) ? $values['redirect_url'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'redirect_url' => $this->redirectUrl,
        );
    }
}

class ActAsGrantSummary
{
    /** @var mixed */
    public $grantId;

    /** @var mixed */
    public $grantee;

    /** @var mixed */
    public $audience;

    /** @var mixed */
    public $approvedScope;

    /** @var mixed */
    public $issuedAt;

    /** @var mixed */
    public $expiresAt;

    /** @var mixed */
    public $renewableUntil;

    /** @var mixed */
    public $revokedAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->grantId = array_key_exists('grant_id', $values) ? $values['grant_id'] : null;
        $this->grantee = array_key_exists('grantee', $values) ? $values['grantee'] : null;
        $this->audience = array_key_exists('audience', $values) ? $values['audience'] : null;
        $this->approvedScope = array_key_exists('approved_scope', $values) ? $values['approved_scope'] : null;
        $this->issuedAt = array_key_exists('issued_at', $values) ? $values['issued_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
        $this->renewableUntil = array_key_exists('renewable_until', $values) ? $values['renewable_until'] : null;
        $this->revokedAt = array_key_exists('revoked_at', $values) ? $values['revoked_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'grant_id' => $this->grantId,
            'grantee' => $this->grantee,
            'audience' => $this->audience,
            'approved_scope' => $this->approvedScope,
            'issued_at' => $this->issuedAt,
            'expires_at' => $this->expiresAt,
            'renewable_until' => $this->renewableUntil,
            'revoked_at' => $this->revokedAt,
        );
    }
}

class ListActAsGrantsResponse
{
    /** @var mixed */
    public $grants;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->grants = array_key_exists('grants', $values) ? $values['grants'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'grants' => $this->grants,
        );
    }
}

class RevokeActAsGrantRequest
{
    /** @var mixed */
    public $grantId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->grantId = array_key_exists('grant_id', $values) ? $values['grant_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'grant_id' => $this->grantId,
        );
    }
}

class RevokeActAsGrantResponse
{
    /** @var mixed */
    public $revokedAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->revokedAt = array_key_exists('revoked_at', $values) ? $values['revoked_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'revoked_at' => $this->revokedAt,
        );
    }
}

class ApplicationClaim
{
    /** @var mixed */
    public $claimId;

    /** @var mixed */
    public $application;

    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $claimValue;

    /** @var mixed */
    public $signatures;

    /** @var mixed */
    public $attestedAt;

    /** @var mixed */
    public $expiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimId = array_key_exists('claim_id', $values) ? $values['claim_id'] : null;
        $this->application = array_key_exists('application', $values) ? $values['application'] : null;
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->claimValue = array_key_exists('claim_value', $values) ? $values['claim_value'] : null;
        $this->signatures = array_key_exists('signatures', $values) ? $values['signatures'] : null;
        $this->attestedAt = array_key_exists('attested_at', $values) ? $values['attested_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_id' => $this->claimId,
            'application' => $this->application,
            'claim_type' => $this->claimType,
            'claim_value' => $this->claimValue,
            'signatures' => $this->signatures,
            'attested_at' => $this->attestedAt,
            'expires_at' => $this->expiresAt,
        );
    }
}

class ApplicationClaimRequest
{
    /** @var mixed */
    public $required;

    /** @var mixed */
    public $optional;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->required = array_key_exists('required', $values) ? $values['required'] : null;
        $this->optional = array_key_exists('optional', $values) ? $values['optional'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'required' => $this->required,
            'optional' => $this->optional,
        );
    }
}

class ApplicationClaimTypePolicy
{
    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $label;

    /** @var mixed */
    public $description;

    /** @var mixed */
    public $valueType;

    /** @var mixed */
    public $maxBytes;

    /** @var mixed */
    public $setBy;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->label = array_key_exists('label', $values) ? $values['label'] : null;
        $this->description = array_key_exists('description', $values) ? $values['description'] : null;
        $this->valueType = array_key_exists('value_type', $values) ? $values['value_type'] : null;
        $this->maxBytes = array_key_exists('max_bytes', $values) ? $values['max_bytes'] : null;
        $this->setBy = array_key_exists('set_by', $values) ? $values['set_by'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
            'label' => $this->label,
            'description' => $this->description,
            'value_type' => $this->valueType,
            'max_bytes' => $this->maxBytes,
            'set_by' => $this->setBy,
        );
    }
}

class ListApplicationClaimTypesResponse
{
    /** @var mixed */
    public $claimTypes;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimTypes = array_key_exists('claim_types', $values) ? $values['claim_types'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_types' => $this->claimTypes,
        );
    }
}

class SetApplicationClaimTypeRequest
{
    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $label;

    /** @var mixed */
    public $description;

    /** @var mixed */
    public $valueType;

    /** @var mixed */
    public $maxBytes;

    /** @var mixed */
    public $setBy;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->label = array_key_exists('label', $values) ? $values['label'] : null;
        $this->description = array_key_exists('description', $values) ? $values['description'] : null;
        $this->valueType = array_key_exists('value_type', $values) ? $values['value_type'] : null;
        $this->maxBytes = array_key_exists('max_bytes', $values) ? $values['max_bytes'] : null;
        $this->setBy = array_key_exists('set_by', $values) ? $values['set_by'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
            'label' => $this->label,
            'description' => $this->description,
            'value_type' => $this->valueType,
            'max_bytes' => $this->maxBytes,
            'set_by' => $this->setBy,
        );
    }
}

class SetApplicationClaimTypeResponse
{
    /** @var mixed */
    public $claimType;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
        );
    }
}

class RemoveApplicationClaimTypeRequest
{
    /** @var mixed */
    public $claimType;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
        );
    }
}

class RemoveApplicationClaimTypeResponse
{
    /** @var mixed */
    public $removed;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->removed = array_key_exists('removed', $values) ? $values['removed'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'removed' => $this->removed,
        );
    }
}

class ListApplicationClaimsRequest
{
    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $applicationId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_user_id' => $this->subjectUserId,
            'application_id' => $this->applicationId,
        );
    }
}

class ListApplicationClaimsResponse
{
    /** @var mixed */
    public $claims;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claims = array_key_exists('claims', $values) ? $values['claims'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claims' => $this->claims,
        );
    }
}

class SetApplicationClaimRequest
{
    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $applicationId;

    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $claimValue;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->claimValue = array_key_exists('claim_value', $values) ? $values['claim_value'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_user_id' => $this->subjectUserId,
            'application_id' => $this->applicationId,
            'claim_type' => $this->claimType,
            'claim_value' => $this->claimValue,
        );
    }
}

class SetApplicationClaimResponse
{
    /** @var mixed */
    public $claim;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claim = array_key_exists('claim', $values) ? $values['claim'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim' => $this->claim,
        );
    }
}

class RemoveApplicationClaimRequest
{
    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $applicationId;

    /** @var mixed */
    public $claimType;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_user_id' => $this->subjectUserId,
            'application_id' => $this->applicationId,
            'claim_type' => $this->claimType,
        );
    }
}

class RemoveApplicationClaimResponse
{
    /** @var mixed */
    public $removed;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->removed = array_key_exists('removed', $values) ? $values['removed'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'removed' => $this->removed,
        );
    }
}

class ListMyApplicationClaimsRequest
{
    /** @var mixed */
    public $applicationId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'application_id' => $this->applicationId,
        );
    }
}

class SetMyApplicationClaimRequest
{
    /** @var mixed */
    public $applicationId;

    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $claimValue;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->claimValue = array_key_exists('claim_value', $values) ? $values['claim_value'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'application_id' => $this->applicationId,
            'claim_type' => $this->claimType,
            'claim_value' => $this->claimValue,
        );
    }
}

class RemoveMyApplicationClaimRequest
{
    /** @var mixed */
    public $applicationId;

    /** @var mixed */
    public $claimType;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->applicationId = array_key_exists('application_id', $values) ? $values['application_id'] : null;
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'application_id' => $this->applicationId,
            'claim_type' => $this->claimType,
        );
    }
}

class ApplicationClaimsRequest
{
    /** @var mixed */
    public $application;

    /** @var mixed */
    public $instanceId;

    /** @var mixed */
    public $requestedAt;

    /** @var mixed */
    public $nonce;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->application = array_key_exists('application', $values) ? $values['application'] : null;
        $this->instanceId = array_key_exists('instance_id', $values) ? $values['instance_id'] : null;
        $this->requestedAt = array_key_exists('requested_at', $values) ? $values['requested_at'] : null;
        $this->nonce = array_key_exists('nonce', $values) ? $values['nonce'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'application' => $this->application,
            'instance_id' => $this->instanceId,
            'requested_at' => $this->requestedAt,
            'nonce' => $this->nonce,
        );
    }
}

class SignedApplicationClaimsRequest
{
    /** @var mixed */
    public $request;

    /** @var mixed */
    public $signature;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->request = array_key_exists('request', $values) ? $values['request'] : null;
        $this->signature = array_key_exists('signature', $values) ? $values['signature'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'request' => $this->request,
            'signature' => $this->signature,
        );
    }
}

class ApplicationClaimsResponse
{
    /** @var mixed */
    public $claims;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claims = array_key_exists('claims', $values) ? $values['claims'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claims' => $this->claims,
        );
    }
}

class RpVerifyApplicationClaimsRequest
{
    /** @var mixed */
    public $application;

    /** @var mixed */
    public $claims;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->application = array_key_exists('application', $values) ? $values['application'] : null;
        $this->claims = array_key_exists('claims', $values) ? $values['claims'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'application' => $this->application,
            'claims' => $this->claims,
        );
    }
}

class ApplicationSessionChallenge
{
    /** @var mixed */
    public $audience;

    /** @var mixed */
    public $challenge;

    /** @var mixed */
    public $expiresAt;

    /** @var mixed */
    public $requestedClaims;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->audience = array_key_exists('audience', $values) ? $values['audience'] : null;
        $this->challenge = array_key_exists('challenge', $values) ? $values['challenge'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
        $this->requestedClaims = array_key_exists('requested_claims', $values) ? $values['requested_claims'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'audience' => $this->audience,
            'challenge' => $this->challenge,
            'expires_at' => $this->expiresAt,
            'requested_claims' => $this->requestedClaims,
        );
    }
}

class ApplicationSessionOpen
{
    /** @var mixed */
    public $caller;

    /** @var mixed */
    public $instanceId;

    /** @var mixed */
    public $audience;

    /** @var mixed */
    public $challenge;

    /** @var mixed */
    public $sessionId;

    /** @var mixed */
    public $openedAt;

    /** @var mixed */
    public $expiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->caller = array_key_exists('caller', $values) ? $values['caller'] : null;
        $this->instanceId = array_key_exists('instance_id', $values) ? $values['instance_id'] : null;
        $this->audience = array_key_exists('audience', $values) ? $values['audience'] : null;
        $this->challenge = array_key_exists('challenge', $values) ? $values['challenge'] : null;
        $this->sessionId = array_key_exists('session_id', $values) ? $values['session_id'] : null;
        $this->openedAt = array_key_exists('opened_at', $values) ? $values['opened_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'caller' => $this->caller,
            'instance_id' => $this->instanceId,
            'audience' => $this->audience,
            'challenge' => $this->challenge,
            'session_id' => $this->sessionId,
            'opened_at' => $this->openedAt,
            'expires_at' => $this->expiresAt,
        );
    }
}

class SignedApplicationSessionOpen
{
    /** @var mixed */
    public $open;

    /** @var mixed */
    public $signature;

    /** @var mixed */
    public $claims;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->open = array_key_exists('open', $values) ? $values['open'] : null;
        $this->signature = array_key_exists('signature', $values) ? $values['signature'] : null;
        $this->claims = array_key_exists('claims', $values) ? $values['claims'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'open' => $this->open,
            'signature' => $this->signature,
            'claims' => $this->claims,
        );
    }
}

class ApplicationSessionAccepted
{
    /** @var mixed */
    public $expiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'expires_at' => $this->expiresAt,
        );
    }
}

class ApplicationCall
{
    /** @var mixed */
    public $sessionId;

    /** @var mixed */
    public $counter;

    /** @var mixed */
    public $requestDigest;

    /** @var mixed */
    public $calledAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->sessionId = array_key_exists('session_id', $values) ? $values['session_id'] : null;
        $this->counter = array_key_exists('counter', $values) ? $values['counter'] : null;
        $this->requestDigest = array_key_exists('request_digest', $values) ? $values['request_digest'] : null;
        $this->calledAt = array_key_exists('called_at', $values) ? $values['called_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'session_id' => $this->sessionId,
            'counter' => $this->counter,
            'request_digest' => $this->requestDigest,
            'called_at' => $this->calledAt,
        );
    }
}

class SignedApplicationCall
{
    /** @var mixed */
    public $call;

    /** @var mixed */
    public $signature;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->call = array_key_exists('call', $values) ? $values['call'] : null;
        $this->signature = array_key_exists('signature', $values) ? $values['signature'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'call' => $this->call,
            'signature' => $this->signature,
        );
    }
}

class CreateDeviceEnrollmentTokenRequest
{
    /** @var mixed */
    public $label;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->label = array_key_exists('label', $values) ? $values['label'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'label' => $this->label,
        );
    }
}

class CreateDeviceEnrollmentTokenResponse
{
    /** @var mixed */
    public $token;

    /** @var mixed */
    public $expiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->token = array_key_exists('token', $values) ? $values['token'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'token' => $this->token,
            'expires_at' => $this->expiresAt,
        );
    }
}

class DeviceEnrollmentRequest
{
    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $algorithm;

    /** @var mixed */
    public $publicKey;

    /** @var mixed */
    public $protection;

    /** @var mixed */
    public $tokenDigest;

    /** @var mixed */
    public $requestedAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->algorithm = array_key_exists('algorithm', $values) ? $values['algorithm'] : null;
        $this->publicKey = array_key_exists('public_key', $values) ? $values['public_key'] : null;
        $this->protection = array_key_exists('protection', $values) ? $values['protection'] : null;
        $this->tokenDigest = array_key_exists('token_digest', $values) ? $values['token_digest'] : null;
        $this->requestedAt = array_key_exists('requested_at', $values) ? $values['requested_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_domain' => $this->subjectDomain,
            'algorithm' => $this->algorithm,
            'public_key' => $this->publicKey,
            'protection' => $this->protection,
            'token_digest' => $this->tokenDigest,
            'requested_at' => $this->requestedAt,
        );
    }
}

class SignedDeviceEnrollmentRequest
{
    /** @var mixed */
    public $request;

    /** @var mixed */
    public $signature;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->request = array_key_exists('request', $values) ? $values['request'] : null;
        $this->signature = array_key_exists('signature', $values) ? $values['signature'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'request' => $this->request,
            'signature' => $this->signature,
        );
    }
}

class EnrollDeviceRequest
{
    /** @var mixed */
    public $signedRequest;

    /** @var mixed */
    public $token;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signedRequest = array_key_exists('signed_request', $values) ? $values['signed_request'] : null;
        $this->token = array_key_exists('token', $values) ? $values['token'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signed_request' => $this->signedRequest,
            'token' => $this->token,
        );
    }
}

class DeviceEnrollment
{
    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $deviceKeyId;

    /** @var mixed */
    public $algorithm;

    /** @var mixed */
    public $publicKey;

    /** @var mixed */
    public $protection;

    /** @var mixed */
    public $evidenceVerified;

    /** @var mixed */
    public $enrolledAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->deviceKeyId = array_key_exists('device_key_id', $values) ? $values['device_key_id'] : null;
        $this->algorithm = array_key_exists('algorithm', $values) ? $values['algorithm'] : null;
        $this->publicKey = array_key_exists('public_key', $values) ? $values['public_key'] : null;
        $this->protection = array_key_exists('protection', $values) ? $values['protection'] : null;
        $this->evidenceVerified = array_key_exists('evidence_verified', $values) ? $values['evidence_verified'] : null;
        $this->enrolledAt = array_key_exists('enrolled_at', $values) ? $values['enrolled_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_user_id' => $this->subjectUserId,
            'subject_domain' => $this->subjectDomain,
            'device_key_id' => $this->deviceKeyId,
            'algorithm' => $this->algorithm,
            'public_key' => $this->publicKey,
            'protection' => $this->protection,
            'evidence_verified' => $this->evidenceVerified,
            'enrolled_at' => $this->enrolledAt,
        );
    }
}

class SignedDeviceEnrollment
{
    /** @var mixed */
    public $enrollment;

    /** @var mixed */
    public $signatures;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->enrollment = array_key_exists('enrollment', $values) ? $values['enrollment'] : null;
        $this->signatures = array_key_exists('signatures', $values) ? $values['signatures'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'enrollment' => $this->enrollment,
            'signatures' => $this->signatures,
        );
    }
}

class EnrollDeviceResponse
{
    /** @var mixed */
    public $enrollment;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->enrollment = array_key_exists('enrollment', $values) ? $values['enrollment'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'enrollment' => $this->enrollment,
        );
    }
}

class DeviceProof
{
    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $deviceKeyId;

    /** @var mixed */
    public $audience;

    /** @var mixed */
    public $challenge;

    /** @var mixed */
    public $issuedAt;

    /** @var mixed */
    public $expiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->deviceKeyId = array_key_exists('device_key_id', $values) ? $values['device_key_id'] : null;
        $this->audience = array_key_exists('audience', $values) ? $values['audience'] : null;
        $this->challenge = array_key_exists('challenge', $values) ? $values['challenge'] : null;
        $this->issuedAt = array_key_exists('issued_at', $values) ? $values['issued_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_user_id' => $this->subjectUserId,
            'subject_domain' => $this->subjectDomain,
            'device_key_id' => $this->deviceKeyId,
            'audience' => $this->audience,
            'challenge' => $this->challenge,
            'issued_at' => $this->issuedAt,
            'expires_at' => $this->expiresAt,
        );
    }
}

class SignedDeviceProof
{
    /** @var mixed */
    public $proof;

    /** @var mixed */
    public $signature;

    /** @var mixed */
    public $enrollment;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->proof = array_key_exists('proof', $values) ? $values['proof'] : null;
        $this->signature = array_key_exists('signature', $values) ? $values['signature'] : null;
        $this->enrollment = array_key_exists('enrollment', $values) ? $values['enrollment'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'proof' => $this->proof,
            'signature' => $this->signature,
            'enrollment' => $this->enrollment,
        );
    }
}

class DeviceCreateEnrollmentTokenRequest
{
    /** @var mixed */
    public $proof;

    /** @var mixed */
    public $label;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->proof = array_key_exists('proof', $values) ? $values['proof'] : null;
        $this->label = array_key_exists('label', $values) ? $values['label'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'proof' => $this->proof,
            'label' => $this->label,
        );
    }
}

class DeviceAuthorizeRequest
{
    /** @var mixed */
    public $signedRequest;

    /** @var mixed */
    public $proof;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signedRequest = array_key_exists('signed_request', $values) ? $values['signed_request'] : null;
        $this->proof = array_key_exists('proof', $values) ? $values['proof'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signed_request' => $this->signedRequest,
            'proof' => $this->proof,
        );
    }
}

class DeviceAuthorizeResponse
{
    /** @var mixed */
    public $redirectUrl;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->redirectUrl = array_key_exists('redirect_url', $values) ? $values['redirect_url'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'redirect_url' => $this->redirectUrl,
        );
    }
}

class DeviceAuthorizeRefusal
{
    /** @var mixed */
    public $code;

    /** @var mixed */
    public $message;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->code = array_key_exists('code', $values) ? $values['code'] : null;
        $this->message = array_key_exists('message', $values) ? $values['message'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'code' => $this->code,
            'message' => $this->message,
        );
    }
}

class DeviceUnenrollRequest
{
    /** @var mixed */
    public $proof;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->proof = array_key_exists('proof', $values) ? $values['proof'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'proof' => $this->proof,
        );
    }
}

class DeviceUnenrollResponse
{
    /** @var mixed */
    public $revokedAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->revokedAt = array_key_exists('revoked_at', $values) ? $values['revoked_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'revoked_at' => $this->revokedAt,
        );
    }
}

class GetDeviceEnrollmentStatusRequest
{
    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $deviceKeyId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->deviceKeyId = array_key_exists('device_key_id', $values) ? $values['device_key_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_user_id' => $this->subjectUserId,
            'device_key_id' => $this->deviceKeyId,
        );
    }
}

class DeviceEnrollmentStatus
{
    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $deviceKeyId;

    /** @var mixed */
    public $state;

    /** @var mixed */
    public $revokedAt;

    /** @var mixed */
    public $checkedAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->deviceKeyId = array_key_exists('device_key_id', $values) ? $values['device_key_id'] : null;
        $this->state = array_key_exists('state', $values) ? $values['state'] : null;
        $this->revokedAt = array_key_exists('revoked_at', $values) ? $values['revoked_at'] : null;
        $this->checkedAt = array_key_exists('checked_at', $values) ? $values['checked_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_user_id' => $this->subjectUserId,
            'subject_domain' => $this->subjectDomain,
            'device_key_id' => $this->deviceKeyId,
            'state' => $this->state,
            'revoked_at' => $this->revokedAt,
            'checked_at' => $this->checkedAt,
        );
    }
}

class SignedDeviceEnrollmentStatus
{
    /** @var mixed */
    public $status;

    /** @var mixed */
    public $signatures;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->status = array_key_exists('status', $values) ? $values['status'] : null;
        $this->signatures = array_key_exists('signatures', $values) ? $values['signatures'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'status' => $this->status,
            'signatures' => $this->signatures,
        );
    }
}

class DeviceSummary
{
    /** @var mixed */
    public $deviceKeyId;

    /** @var mixed */
    public $label;

    /** @var mixed */
    public $algorithm;

    /** @var mixed */
    public $protection;

    /** @var mixed */
    public $evidenceVerified;

    /** @var mixed */
    public $enrolledAt;

    /** @var mixed */
    public $lastUsedAt;

    /** @var mixed */
    public $revokedAt;

    /** @var mixed */
    public $enrolledByDeviceKeyId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->deviceKeyId = array_key_exists('device_key_id', $values) ? $values['device_key_id'] : null;
        $this->label = array_key_exists('label', $values) ? $values['label'] : null;
        $this->algorithm = array_key_exists('algorithm', $values) ? $values['algorithm'] : null;
        $this->protection = array_key_exists('protection', $values) ? $values['protection'] : null;
        $this->evidenceVerified = array_key_exists('evidence_verified', $values) ? $values['evidence_verified'] : null;
        $this->enrolledAt = array_key_exists('enrolled_at', $values) ? $values['enrolled_at'] : null;
        $this->lastUsedAt = array_key_exists('last_used_at', $values) ? $values['last_used_at'] : null;
        $this->revokedAt = array_key_exists('revoked_at', $values) ? $values['revoked_at'] : null;
        $this->enrolledByDeviceKeyId = array_key_exists('enrolled_by_device_key_id', $values) ? $values['enrolled_by_device_key_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'device_key_id' => $this->deviceKeyId,
            'label' => $this->label,
            'algorithm' => $this->algorithm,
            'protection' => $this->protection,
            'evidence_verified' => $this->evidenceVerified,
            'enrolled_at' => $this->enrolledAt,
            'last_used_at' => $this->lastUsedAt,
            'revoked_at' => $this->revokedAt,
            'enrolled_by_device_key_id' => $this->enrolledByDeviceKeyId,
        );
    }
}

class ListDevicesResponse
{
    /** @var mixed */
    public $devices;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->devices = array_key_exists('devices', $values) ? $values['devices'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'devices' => $this->devices,
        );
    }
}

class RevokeDeviceRequest
{
    /** @var mixed */
    public $deviceKeyId;

    /** @var mixed */
    public $compromisedSince;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->deviceKeyId = array_key_exists('device_key_id', $values) ? $values['device_key_id'] : null;
        $this->compromisedSince = array_key_exists('compromised_since', $values) ? $values['compromised_since'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'device_key_id' => $this->deviceKeyId,
            'compromised_since' => $this->compromisedSince,
        );
    }
}

class RevokeDeviceResponse
{
    /** @var mixed */
    public $revokedAt;

    /** @var mixed */
    public $alsoRevoked;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->revokedAt = array_key_exists('revoked_at', $values) ? $values['revoked_at'] : null;
        $this->alsoRevoked = array_key_exists('also_revoked', $values) ? $values['also_revoked'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'revoked_at' => $this->revokedAt,
            'also_revoked' => $this->alsoRevoked,
        );
    }
}

class ListUserDevicesRequest
{
    /** @var mixed */
    public $userId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
        );
    }
}

class RevokeUserDeviceRequest
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $deviceKeyId;

    /** @var mixed */
    public $compromisedSince;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->deviceKeyId = array_key_exists('device_key_id', $values) ? $values['device_key_id'] : null;
        $this->compromisedSince = array_key_exists('compromised_since', $values) ? $values['compromised_since'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'device_key_id' => $this->deviceKeyId,
            'compromised_since' => $this->compromisedSince,
        );
    }
}

class SavedApproval
{
    /** @var mixed */
    public $approvalId;

    /** @var mixed */
    public $audience;

    /** @var mixed */
    public $application;

    /** @var mixed */
    public $claimTypes;

    /** @var mixed */
    public $issuedAt;

    /** @var mixed */
    public $expiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->approvalId = array_key_exists('approval_id', $values) ? $values['approval_id'] : null;
        $this->audience = array_key_exists('audience', $values) ? $values['audience'] : null;
        $this->application = array_key_exists('application', $values) ? $values['application'] : null;
        $this->claimTypes = array_key_exists('claim_types', $values) ? $values['claim_types'] : null;
        $this->issuedAt = array_key_exists('issued_at', $values) ? $values['issued_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'approval_id' => $this->approvalId,
            'audience' => $this->audience,
            'application' => $this->application,
            'claim_types' => $this->claimTypes,
            'issued_at' => $this->issuedAt,
            'expires_at' => $this->expiresAt,
        );
    }
}

class ListSavedApprovalsResponse
{
    /** @var mixed */
    public $approvals;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->approvals = array_key_exists('approvals', $values) ? $values['approvals'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'approvals' => $this->approvals,
        );
    }
}

class RevokeSavedApprovalRequest
{
    /** @var mixed */
    public $approvalId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->approvalId = array_key_exists('approval_id', $values) ? $values['approval_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'approval_id' => $this->approvalId,
        );
    }
}

class RevokeSavedApprovalResponse
{
    /** @var mixed */
    public $revokedAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->revokedAt = array_key_exists('revoked_at', $values) ? $values['revoked_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'revoked_at' => $this->revokedAt,
        );
    }
}

class ListUserSavedApprovalsRequest
{
    /** @var mixed */
    public $userId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
        );
    }
}

class RevokeUserSavedApprovalRequest
{
    /** @var mixed */
    public $userId;

    /** @var mixed */
    public $approvalId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->userId = array_key_exists('user_id', $values) ? $values['user_id'] : null;
        $this->approvalId = array_key_exists('approval_id', $values) ? $values['approval_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'user_id' => $this->userId,
            'approval_id' => $this->approvalId,
        );
    }
}

class PreviewReleasePolicyRequest
{
    /** @var mixed */
    public $audience;

    /** @var mixed */
    public $requiredClaims;

    /** @var mixed */
    public $optionalClaims;

    /** @var mixed */
    public $availableClaims;

    /** @var mixed */
    public $userChoices;

    /** @var mixed */
    public $tempAudience;

    /** @var mixed */
    public $tempClaimType;

    /** @var mixed */
    public $tempDisposition;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->audience = array_key_exists('audience', $values) ? $values['audience'] : null;
        $this->requiredClaims = array_key_exists('required_claims', $values) ? $values['required_claims'] : null;
        $this->optionalClaims = array_key_exists('optional_claims', $values) ? $values['optional_claims'] : null;
        $this->availableClaims = array_key_exists('available_claims', $values) ? $values['available_claims'] : null;
        $this->userChoices = array_key_exists('user_choices', $values) ? $values['user_choices'] : null;
        $this->tempAudience = array_key_exists('temp_audience', $values) ? $values['temp_audience'] : null;
        $this->tempClaimType = array_key_exists('temp_claim_type', $values) ? $values['temp_claim_type'] : null;
        $this->tempDisposition = array_key_exists('temp_disposition', $values) ? $values['temp_disposition'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'audience' => $this->audience,
            'required_claims' => $this->requiredClaims,
            'optional_claims' => $this->optionalClaims,
            'available_claims' => $this->availableClaims,
            'user_choices' => $this->userChoices,
            'temp_audience' => $this->tempAudience,
            'temp_claim_type' => $this->tempClaimType,
            'temp_disposition' => $this->tempDisposition,
        );
    }
}

class PreviewReleaseRow
{
    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $required;

    /** @var mixed */
    public $available;

    /** @var mixed */
    public $locked;

    /** @var mixed */
    public $policy;

    /** @var mixed */
    public $defaultGranted;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->required = array_key_exists('required', $values) ? $values['required'] : null;
        $this->available = array_key_exists('available', $values) ? $values['available'] : null;
        $this->locked = array_key_exists('locked', $values) ? $values['locked'] : null;
        $this->policy = array_key_exists('policy', $values) ? $values['policy'] : null;
        $this->defaultGranted = array_key_exists('default_granted', $values) ? $values['default_granted'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
            'required' => $this->required,
            'available' => $this->available,
            'locked' => $this->locked,
            'policy' => $this->policy,
            'default_granted' => $this->defaultGranted,
        );
    }
}

class PreviewReleasePolicyResponse
{
    /** @var mixed */
    public $forcedAllow;

    /** @var mixed */
    public $forcedDeny;

    /** @var mixed */
    public $authorizedClaims;

    /** @var mixed */
    public $rows;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->forcedAllow = array_key_exists('forced_allow', $values) ? $values['forced_allow'] : null;
        $this->forcedDeny = array_key_exists('forced_deny', $values) ? $values['forced_deny'] : null;
        $this->authorizedClaims = array_key_exists('authorized_claims', $values) ? $values['authorized_claims'] : null;
        $this->rows = array_key_exists('rows', $values) ? $values['rows'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'forced_allow' => $this->forcedAllow,
            'forced_deny' => $this->forcedDeny,
            'authorized_claims' => $this->authorizedClaims,
            'rows' => $this->rows,
        );
    }
}

class PreviewIssuerPolicyRequest
{
    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $deniedDomains;

    /** @var mixed */
    public $deniedTlds;

    /** @var mixed */
    public $issuerUserId;

    /** @var mixed */
    public $claimType;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->deniedDomains = array_key_exists('denied_domains', $values) ? $values['denied_domains'] : null;
        $this->deniedTlds = array_key_exists('denied_tlds', $values) ? $values['denied_tlds'] : null;
        $this->issuerUserId = array_key_exists('issuer_user_id', $values) ? $values['issuer_user_id'] : null;
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_domain' => $this->subjectDomain,
            'denied_domains' => $this->deniedDomains,
            'denied_tlds' => $this->deniedTlds,
            'issuer_user_id' => $this->issuerUserId,
            'claim_type' => $this->claimType,
        );
    }
}

class PreviewIssuerPolicyResponse
{
    /** @var mixed */
    public $deniedDomains;

    /** @var mixed */
    public $deniedTlds;

    /** @var mixed */
    public $allowed;

    /** @var mixed */
    public $reason;

    /** @var mixed */
    public $userCanIssue;

    /** @var mixed */
    public $attestedClaimTtlSeconds;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->deniedDomains = array_key_exists('denied_domains', $values) ? $values['denied_domains'] : null;
        $this->deniedTlds = array_key_exists('denied_tlds', $values) ? $values['denied_tlds'] : null;
        $this->allowed = array_key_exists('allowed', $values) ? $values['allowed'] : null;
        $this->reason = array_key_exists('reason', $values) ? $values['reason'] : null;
        $this->userCanIssue = array_key_exists('user_can_issue', $values) ? $values['user_can_issue'] : null;
        $this->attestedClaimTtlSeconds = array_key_exists('attested_claim_ttl_seconds', $values) ? $values['attested_claim_ttl_seconds'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'denied_domains' => $this->deniedDomains,
            'denied_tlds' => $this->deniedTlds,
            'allowed' => $this->allowed,
            'reason' => $this->reason,
            'user_can_issue' => $this->userCanIssue,
            'attested_claim_ttl_seconds' => $this->attestedClaimTtlSeconds,
        );
    }
}

class InspectSigningRequestRequest
{
    /** @var mixed */
    public $signedRequest;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signedRequest = array_key_exists('signed_request', $values) ? $values['signed_request'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signed_request' => $this->signedRequest,
        );
    }
}

class InspectSigningRequestResponse
{
    /** @var mixed */
    public $subjectUserId;

    /** @var mixed */
    public $subjectDomain;

    /** @var mixed */
    public $requestedClaimTypes;

    /** @var mixed */
    public $expiresAt;

    /** @var mixed */
    public $issuableClaimTypes;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subjectUserId = array_key_exists('subject_user_id', $values) ? $values['subject_user_id'] : null;
        $this->subjectDomain = array_key_exists('subject_domain', $values) ? $values['subject_domain'] : null;
        $this->requestedClaimTypes = array_key_exists('requested_claim_types', $values) ? $values['requested_claim_types'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
        $this->issuableClaimTypes = array_key_exists('issuable_claim_types', $values) ? $values['issuable_claim_types'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject_user_id' => $this->subjectUserId,
            'subject_domain' => $this->subjectDomain,
            'requested_claim_types' => $this->requestedClaimTypes,
            'expires_at' => $this->expiresAt,
            'issuable_claim_types' => $this->issuableClaimTypes,
        );
    }
}

class IssueForSigningRequestRequest
{
    /** @var mixed */
    public $signedRequest;

    /** @var mixed */
    public $claimTypes;

    /** @var mixed */
    public $claimValues;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signedRequest = array_key_exists('signed_request', $values) ? $values['signed_request'] : null;
        $this->claimTypes = array_key_exists('claim_types', $values) ? $values['claim_types'] : null;
        $this->claimValues = array_key_exists('claim_values', $values) ? $values['claim_values'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signed_request' => $this->signedRequest,
            'claim_types' => $this->claimTypes,
            'claim_values' => $this->claimValues,
        );
    }
}

class IssuedClaimResult
{
    /** @var mixed */
    public $claimType;

    /** @var mixed */
    public $outcome;

    /** @var mixed */
    public $message;

    /** @var mixed */
    public $claimCode;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->claimType = array_key_exists('claim_type', $values) ? $values['claim_type'] : null;
        $this->outcome = array_key_exists('outcome', $values) ? $values['outcome'] : null;
        $this->message = array_key_exists('message', $values) ? $values['message'] : null;
        $this->claimCode = array_key_exists('claim_code', $values) ? $values['claim_code'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'claim_type' => $this->claimType,
            'outcome' => $this->outcome,
            'message' => $this->message,
            'claim_code' => $this->claimCode,
        );
    }
}

class IssueForSigningRequestResponse
{
    /** @var mixed */
    public $results;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->results = array_key_exists('results', $values) ? $values['results'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'results' => $this->results,
        );
    }
}

class HumanRequest
{
    /** @var mixed */
    public $signerOrigin;

    /** @var mixed */
    public $requestId;

    /** @var mixed */
    public $subject;

    /** @var mixed */
    public $subjectName;

    /** @var mixed */
    public $signerName;

    /** @var mixed */
    public $issuedAt;

    /** @var mixed */
    public $expiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signerOrigin = array_key_exists('signer_origin', $values) ? $values['signer_origin'] : null;
        $this->requestId = array_key_exists('request_id', $values) ? $values['request_id'] : null;
        $this->subject = array_key_exists('subject', $values) ? $values['subject'] : null;
        $this->subjectName = array_key_exists('subject_name', $values) ? $values['subject_name'] : null;
        $this->signerName = array_key_exists('signer_name', $values) ? $values['signer_name'] : null;
        $this->issuedAt = array_key_exists('issued_at', $values) ? $values['issued_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signer_origin' => $this->signerOrigin,
            'request_id' => $this->requestId,
            'subject' => $this->subject,
            'subject_name' => $this->subjectName,
            'signer_name' => $this->signerName,
            'issued_at' => $this->issuedAt,
            'expires_at' => $this->expiresAt,
        );
    }
}

class HumanAnswer
{
    /** @var mixed */
    public $request;

    /** @var mixed */
    public $signer;

    /** @var mixed */
    public $signerKeyId;

    /** @var mixed */
    public $signerKey;

    /** @var mixed */
    public $signedAt;

    /** @var mixed */
    public $expiresAt;

    /** @var mixed */
    public $validatedHuman;

    /** @var mixed */
    public $portable;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->request = array_key_exists('request', $values) ? $values['request'] : null;
        $this->signer = array_key_exists('signer', $values) ? $values['signer'] : null;
        $this->signerKeyId = array_key_exists('signer_key_id', $values) ? $values['signer_key_id'] : null;
        $this->signerKey = array_key_exists('signer_key', $values) ? $values['signer_key'] : null;
        $this->signedAt = array_key_exists('signed_at', $values) ? $values['signed_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
        $this->validatedHuman = array_key_exists('validated_human', $values) ? $values['validated_human'] : null;
        $this->portable = array_key_exists('portable', $values) ? $values['portable'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'request' => $this->request,
            'signer' => $this->signer,
            'signer_key_id' => $this->signerKeyId,
            'signer_key' => $this->signerKey,
            'signed_at' => $this->signedAt,
            'expires_at' => $this->expiresAt,
            'validated_human' => $this->validatedHuman,
            'portable' => $this->portable,
        );
    }
}

class SignedHumanAnswer
{
    /** @var mixed */
    public $answer;

    /** @var mixed */
    public $userSignature;

    /** @var mixed */
    public $domainKeyId;

    /** @var mixed */
    public $domainSignature;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->answer = array_key_exists('answer', $values) ? $values['answer'] : null;
        $this->userSignature = array_key_exists('user_signature', $values) ? $values['user_signature'] : null;
        $this->domainKeyId = array_key_exists('domain_key_id', $values) ? $values['domain_key_id'] : null;
        $this->domainSignature = array_key_exists('domain_signature', $values) ? $values['domain_signature'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'answer' => $this->answer,
            'user_signature' => $this->userSignature,
            'domain_key_id' => $this->domainKeyId,
            'domain_signature' => $this->domainSignature,
        );
    }
}

class HumanTicket
{
    /** @var mixed */
    public $domain;

    /** @var mixed */
    public $requestId;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->domain = array_key_exists('domain', $values) ? $values['domain'] : null;
        $this->requestId = array_key_exists('request_id', $values) ? $values['request_id'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'domain' => $this->domain,
            'request_id' => $this->requestId,
        );
    }
}

class HumanInvitation
{
    /** @var mixed */
    public $request;

    /** @var mixed */
    public $domainKeyId;

    /** @var mixed */
    public $domainSignature;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->request = array_key_exists('request', $values) ? $values['request'] : null;
        $this->domainKeyId = array_key_exists('domain_key_id', $values) ? $values['domain_key_id'] : null;
        $this->domainSignature = array_key_exists('domain_signature', $values) ? $values['domain_signature'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'request' => $this->request,
            'domain_key_id' => $this->domainKeyId,
            'domain_signature' => $this->domainSignature,
        );
    }
}

class HumanProof
{
    /** @var mixed */
    public $endorsements;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->endorsements = array_key_exists('endorsements', $values) ? $values['endorsements'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'endorsements' => $this->endorsements,
        );
    }
}

class HumanDeposit
{
    /** @var mixed */
    public $direct;

    /** @var mixed */
    public $proof;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->direct = array_key_exists('direct', $values) ? $values['direct'] : null;
        $this->proof = array_key_exists('proof', $values) ? $values['proof'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'direct' => $this->direct,
            'proof' => $this->proof,
        );
    }
}

class HumanRefreshGrant
{
    /** @var mixed */
    public $subject;

    /** @var mixed */
    public $application;

    /** @var mixed */
    public $nonce;

    /** @var mixed */
    public $expiresAt;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->subject = array_key_exists('subject', $values) ? $values['subject'] : null;
        $this->application = array_key_exists('application', $values) ? $values['application'] : null;
        $this->nonce = array_key_exists('nonce', $values) ? $values['nonce'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'subject' => $this->subject,
            'application' => $this->application,
            'nonce' => $this->nonce,
            'expires_at' => $this->expiresAt,
        );
    }
}

class HumanRefreshTicket
{
    /** @var mixed */
    public $grant;

    /** @var mixed */
    public $keyId;

    /** @var mixed */
    public $signature;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->grant = array_key_exists('grant', $values) ? $values['grant'] : null;
        $this->keyId = array_key_exists('key_id', $values) ? $values['key_id'] : null;
        $this->signature = array_key_exists('signature', $values) ? $values['signature'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'grant' => $this->grant,
            'key_id' => $this->keyId,
            'signature' => $this->signature,
        );
    }
}

class HumanQuorum
{
    /** @var mixed */
    public $directSeeds;

    /** @var mixed */
    public $distinctSeeds;

    /** @var mixed */
    public $downstreamPeople;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->directSeeds = array_key_exists('direct_seeds', $values) ? $values['direct_seeds'] : null;
        $this->distinctSeeds = array_key_exists('distinct_seeds', $values) ? $values['distinct_seeds'] : null;
        $this->downstreamPeople = array_key_exists('downstream_people', $values) ? $values['downstream_people'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'direct_seeds' => $this->directSeeds,
            'distinct_seeds' => $this->distinctSeeds,
            'downstream_people' => $this->downstreamPeople,
        );
    }
}

class HumanPolicy
{
    /** @var mixed */
    public $accounts;

    /** @var mixed */
    public $domains;

    /** @var mixed */
    public $quorum;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->accounts = array_key_exists('accounts', $values) ? $values['accounts'] : null;
        $this->domains = array_key_exists('domains', $values) ? $values['domains'] : null;
        $this->quorum = array_key_exists('quorum', $values) ? $values['quorum'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'accounts' => $this->accounts,
            'domains' => $this->domains,
            'quorum' => $this->quorum,
        );
    }
}

class HumanEdge
{
    /** @var mixed */
    public $requestId;

    /** @var mixed */
    public $subject;

    /** @var mixed */
    public $subjectName;

    /** @var mixed */
    public $signer;

    /** @var mixed */
    public $signerName;

    /** @var mixed */
    public $signedAt;

    /** @var mixed */
    public $expiresAt;

    /** @var mixed */
    public $validatedHuman;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->requestId = array_key_exists('request_id', $values) ? $values['request_id'] : null;
        $this->subject = array_key_exists('subject', $values) ? $values['subject'] : null;
        $this->subjectName = array_key_exists('subject_name', $values) ? $values['subject_name'] : null;
        $this->signer = array_key_exists('signer', $values) ? $values['signer'] : null;
        $this->signerName = array_key_exists('signer_name', $values) ? $values['signer_name'] : null;
        $this->signedAt = array_key_exists('signed_at', $values) ? $values['signed_at'] : null;
        $this->expiresAt = array_key_exists('expires_at', $values) ? $values['expires_at'] : null;
        $this->validatedHuman = array_key_exists('validated_human', $values) ? $values['validated_human'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'request_id' => $this->requestId,
            'subject' => $this->subject,
            'subject_name' => $this->subjectName,
            'signer' => $this->signer,
            'signer_name' => $this->signerName,
            'signed_at' => $this->signedAt,
            'expires_at' => $this->expiresAt,
            'validated_human' => $this->validatedHuman,
        );
    }
}

class TrustChange
{
    /** @var mixed */
    public $action;

    /** @var mixed */
    public $target;

    /** @var mixed */
    public $reason;

    /** @var mixed */
    public $policy;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->action = array_key_exists('action', $values) ? $values['action'] : null;
        $this->target = array_key_exists('target', $values) ? $values['target'] : null;
        $this->reason = array_key_exists('reason', $values) ? $values['reason'] : null;
        $this->policy = array_key_exists('policy', $values) ? $values['policy'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'action' => $this->action,
            'target' => $this->target,
            'reason' => $this->reason,
            'policy' => $this->policy,
        );
    }
}

class TrustDecision
{
    /** @var mixed */
    public $change;

    /** @var mixed */
    public $actor;

    /** @var mixed */
    public $changedAt;

    /** @var mixed */
    public $affected;

    /** @var mixed */
    public $revision;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->change = array_key_exists('change', $values) ? $values['change'] : null;
        $this->actor = array_key_exists('actor', $values) ? $values['actor'] : null;
        $this->changedAt = array_key_exists('changed_at', $values) ? $values['changed_at'] : null;
        $this->affected = array_key_exists('affected', $values) ? $values['affected'] : null;
        $this->revision = array_key_exists('revision', $values) ? $values['revision'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'change' => $this->change,
            'actor' => $this->actor,
            'changed_at' => $this->changedAt,
            'affected' => $this->affected,
            'revision' => $this->revision,
        );
    }
}

class TrustGraph
{
    /** @var mixed */
    public $policy;

    /** @var mixed */
    public $seeds;

    /** @var mixed */
    public $trusted;

    /** @var mixed */
    public $excluded;

    /** @var mixed */
    public $edges;

    /** @var mixed */
    public $decisions;

    /** @var mixed */
    public $revision;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->policy = array_key_exists('policy', $values) ? $values['policy'] : null;
        $this->seeds = array_key_exists('seeds', $values) ? $values['seeds'] : null;
        $this->trusted = array_key_exists('trusted', $values) ? $values['trusted'] : null;
        $this->excluded = array_key_exists('excluded', $values) ? $values['excluded'] : null;
        $this->edges = array_key_exists('edges', $values) ? $values['edges'] : null;
        $this->decisions = array_key_exists('decisions', $values) ? $values['decisions'] : null;
        $this->revision = array_key_exists('revision', $values) ? $values['revision'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'policy' => $this->policy,
            'seeds' => $this->seeds,
            'trusted' => $this->trusted,
            'excluded' => $this->excluded,
            'edges' => $this->edges,
            'decisions' => $this->decisions,
            'revision' => $this->revision,
        );
    }
}

class TrustPreview
{
    /** @var mixed */
    public $change;

    /** @var mixed */
    public $revision;

    /** @var mixed */
    public $affected;

    /** @var mixed */
    public $lost;

    /** @var mixed */
    public $gained;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->change = array_key_exists('change', $values) ? $values['change'] : null;
        $this->revision = array_key_exists('revision', $values) ? $values['revision'] : null;
        $this->affected = array_key_exists('affected', $values) ? $values['affected'] : null;
        $this->lost = array_key_exists('lost', $values) ? $values['lost'] : null;
        $this->gained = array_key_exists('gained', $values) ? $values['gained'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'change' => $this->change,
            'revision' => $this->revision,
            'affected' => $this->affected,
            'lost' => $this->lost,
            'gained' => $this->gained,
        );
    }
}

class HumanRequestTarget
{
    /** @var mixed */
    public $signerName;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->signerName = array_key_exists('signer_name', $values) ? $values['signer_name'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'signer_name' => $this->signerName,
        );
    }
}

class PersonalTrust
{
    /** @var mixed */
    public $trusted;

    /** @var mixed */
    public $pending;

    /** @var mixed */
    public $received;

    /** @param array<string,mixed> $values */
    public function __construct(array $values = array())
    {
        $this->trusted = array_key_exists('trusted', $values) ? $values['trusted'] : null;
        $this->pending = array_key_exists('pending', $values) ? $values['pending'] : null;
        $this->received = array_key_exists('received', $values) ? $values['received'] : null;
    }

    /** @return array<string,mixed> */
    public function toArray()
    {
        return array(
            'trusted' => $this->trusted,
            'pending' => $this->pending,
            'received' => $this->received,
        );
    }
}

