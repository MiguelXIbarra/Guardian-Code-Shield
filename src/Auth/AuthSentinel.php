<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian\Auth;

use SoftwareTech\Guardian\Exceptions\SecurityException;

/**
 * G-Auth Sentinel: RFC 6238 TOTP MFA, constant-time HMAC-SHA256 webhook signing, and session fingerprinting.
 */
final class AuthSentinel
{
    private const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    public function __construct(
        private readonly int $totpDigits = 6,
        private readonly int $totpPeriodSeconds = 30,
        private readonly int $totpWindow = 1,
    ) {
    }

    /**
     * Generates a cryptographically secure Base32 secret compatible with Google Authenticator / Authy.
     */
    public function generateTotpSecret(int $length = 32): string
    {
        $alphabetLen = strlen(self::BASE32_ALPHABET);
        $secret = '';
        for ($i = 0; $i < $length; $i++) {
            $secret .= self::BASE32_ALPHABET[random_int(0, $alphabetLen - 1)];
        }

        return $secret;
    }

    public function buildProvisioningUri(string $issuer, string $accountEmail, string $base32Secret): string
    {
        $label = rawurlencode($issuer . ':' . $accountEmail);

        return sprintf(
            'otpauth://totp/%s?secret=%s&issuer=%s&digits=%d&period=%d',
            $label,
            rawurlencode($base32Secret),
            rawurlencode($issuer),
            $this->totpDigits,
            $this->totpPeriodSeconds,
        );
    }

    /**
     * Computes an RFC 6238 TOTP code for a given Base32 secret and Unix timestamp.
     */
    public function generateTotp(string $base32Secret, ?int $timestamp = null): string
    {
        $ts = $timestamp ?? time();
        $counter = intdiv($ts, $this->totpPeriodSeconds);
        $binaryKey = $this->decodeBase32($base32Secret);

        $counterBytes = pack('N*', 0) . pack('N*', $counter);
        $hash = hash_hmac('sha1', $counterBytes, $binaryKey, true);
        $offset = ord($hash[19]) & 0x0F;

        $binaryCode = ((ord($hash[$offset]) & 0x7F) << 24)
            | ((ord($hash[$offset + 1]) & 0xFF) << 16)
            | ((ord($hash[$offset + 2]) & 0xFF) << 8)
            | (ord($hash[$offset + 3]) & 0xFF);

        $mod = 10 ** $this->totpDigits;

        return str_pad((string) ($binaryCode % $mod), $this->totpDigits, '0', STR_PAD_LEFT);
    }

    /**
     * Constant-time TOTP verification across the configured drift window.
     */
    public function verifyTotp(string $base32Secret, string $code, ?int $timestamp = null): bool
    {
        $cleanCode = trim($code);
        if (strlen($cleanCode) !== $this->totpDigits || !ctype_digit($cleanCode)) {
            return false;
        }

        $ts = $timestamp ?? time();
        for ($step = -$this->totpWindow; $step <= $this->totpWindow; $step++) {
            $candidate = $this->generateTotp($base32Secret, $ts + ($step * $this->totpPeriodSeconds));
            if (hash_equals($candidate, $cleanCode)) {
                return true;
            }
        }

        return false;
    }

    public function signPayload(string $rawBody, string $secret): string
    {
        return hash_hmac('sha256', $rawBody, $secret);
    }

    public function verifySignature(string $rawBody, string $providedSignature, string $secret): bool
    {
        if ($secret === '' || $providedSignature === '') {
            return false;
        }

        $expected = $this->signPayload($rawBody, $secret);
        $normalizedProvided = str_starts_with($providedSignature, 'sha256=')
            ? substr($providedSignature, 7)
            : $providedSignature;

        return hash_equals($expected, strtolower(trim($normalizedProvided)));
    }

    /**
     * Builds a deterministic SHA-256 session fingerprint to detect token/session hijacking.
     */
    public function buildSessionFingerprint(string $ipAddress, string $userAgent, bool $maskIpv4Subnet = true): string
    {
        $ipKey = trim($ipAddress);
        if ($maskIpv4Subnet && filter_var($ipKey, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            $octets = explode('.', $ipKey);
            $ipKey = $octets[0] . '.' . $octets[1] . '.' . $octets[2] . '.0/24';
        }

        $uaKey = strtolower(trim($userAgent));

        return hash('sha256', $ipKey . '|' . $uaKey);
    }

    public function verifySessionFingerprint(
        string $expectedFingerprint,
        string $ipAddress,
        string $userAgent,
        bool $maskIpv4Subnet = true,
    ): bool {
        if ($expectedFingerprint === '') {
            return false;
        }

        $current = $this->buildSessionFingerprint($ipAddress, $userAgent, $maskIpv4Subnet);

        return hash_equals($expectedFingerprint, $current);
    }

    private function decodeBase32(string $secret): string
    {
        $clean = strtoupper(preg_replace('/[^A-Z2-7]/', '', strtoupper($secret)) ?? '');
        if ($clean === '') {
            throw new SecurityException('Invalid Base32 TOTP secret.', 'auth_sentinel', 400);
        }

        $binary = '';
        foreach (str_split($clean) as $char) {
            $pos = strpos(self::BASE32_ALPHABET, $char);
            if ($pos === false) {
                throw new SecurityException('Invalid Base32 character in TOTP secret.', 'auth_sentinel', 400);
            }
            $binary .= str_pad(decbin($pos), 5, '0', STR_PAD_LEFT);
        }

        $bytes = '';
        foreach (str_split($binary, 8) as $chunk) {
            if (strlen($chunk) === 8) {
                $bytes .= chr((int) bindec($chunk));
            }
        }

        return $bytes;
    }
}
