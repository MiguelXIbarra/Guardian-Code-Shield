<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian\Tests;

use PHPUnit\Framework\TestCase;
use SoftwareTech\Guardian\Auth\AuthSentinel;

final class AuthSentinelTest extends TestCase
{
    public function testTotpMatchesRfc6238TestVectorAndRespectsDriftWindow(): void
    {
        $sentinel = new AuthSentinel(totpDigits: 6, totpPeriodSeconds: 30, totpWindow: 1);

        // RFC 6238 ASCII "12345678901234567890" encoded in Base32
        $rfcSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
        self::assertSame('287082', $sentinel->generateTotp($rfcSecret, 59));
        self::assertTrue($sentinel->verifyTotp($rfcSecret, '287082', 59));
        self::assertTrue($sentinel->verifyTotp($rfcSecret, '287082', 75)); // +1 step within window
        self::assertFalse($sentinel->verifyTotp($rfcSecret, '000000', 59));
    }

    public function testGeneratedSecretAndProvisioningUriAreValid(): void
    {
        $sentinel = new AuthSentinel();
        $secret = $sentinel->generateTotpSecret(32);
        $uri = $sentinel->buildProvisioningUri('Software Technologies', 'sec@softwaretechnologies.com', $secret);

        self::assertMatchesRegularExpression('/^[A-Z2-7]{32}$/', $secret);
        self::assertStringStartsWith('otpauth://totp/', $uri);
        self::assertStringContainsString('secret=' . $secret, $uri);
    }

    public function testWebhookSignatureAndSessionFingerprintVerification(): void
    {
        $sentinel = new AuthSentinel();
        $payload = '{"event":"taskUpdated","task_id":"991"}';
        $sig = $sentinel->signPayload($payload, 'hmac_secret_2026');

        self::assertTrue($sentinel->verifySignature($payload, $sig, 'hmac_secret_2026'));
        self::assertTrue($sentinel->verifySignature($payload, 'sha256=' . $sig, 'hmac_secret_2026'));
        self::assertFalse($sentinel->verifySignature($payload, $sig, 'wrong_secret'));

        $fp = $sentinel->buildSessionFingerprint('192.168.10.42', 'Mozilla/5.0');
        self::assertTrue($sentinel->verifySessionFingerprint($fp, '192.168.10.99', 'Mozilla/5.0'));
        self::assertFalse($sentinel->verifySessionFingerprint($fp, '10.0.0.5', 'Mozilla/5.0'));
    }
}
