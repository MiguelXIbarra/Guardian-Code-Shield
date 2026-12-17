<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian\Tests;

use PHPUnit\Framework\TestCase;
use SoftwareTech\Guardian\Crypto\CryptoVault;
use SoftwareTech\Guardian\Exceptions\CryptoException;

final class CryptoVaultTest extends TestCase
{
    public function testEncryptsAndDecryptsWithRandomIvAndAadBinding(): void
    {
        $key = CryptoVault::generateRawKey();
        $vault = new CryptoVault(['k1' => $key], 'k1');

        $aad = 'user:42|field:totp_secret';
        $env1 = $vault->encrypt('JBSWY3DPEHPK3PXP', $aad);
        $env2 = $vault->encrypt('JBSWY3DPEHPK3PXP', $aad);

        self::assertNotSame($env1, $env2);
        self::assertStringStartsWith('enc:v1:k1:', $env1);
        self::assertSame('JBSWY3DPEHPK3PXP', $vault->decrypt($env1, $aad));

        $this->expectException(CryptoException::class);
        $vault->decrypt($env1, 'wrong-aad');
    }

    public function testSupportsZeroDowntimeKeyRotation(): void
    {
        $k1 = CryptoVault::generateRawKey();
        $k2 = CryptoVault::generateRawKey();

        $oldVault = new CryptoVault(['k1' => $k1], 'k1');
        $oldEnvelope = $oldVault->encrypt('clabe_confidencial_123');

        $rotatedVault = new CryptoVault(['k1' => $k1, 'k2' => $k2], 'k2');
        self::assertSame('clabe_confidencial_123', $rotatedVault->decrypt($oldEnvelope));

        $newEnvelope = $rotatedVault->rotateEnvelope($oldEnvelope);
        self::assertStringStartsWith('enc:v1:k2:', $newEnvelope);
        self::assertSame('clabe_confidencial_123', $rotatedVault->decrypt($newEnvelope));
    }

    public function testRejectsInvalidKeyLength(): void
    {
        $this->expectException(CryptoException::class);
        new CryptoVault(['k1' => 'too-short'], 'k1');
    }
}
