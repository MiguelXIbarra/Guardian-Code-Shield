<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian\Crypto;

use SoftwareTech\Guardian\Exceptions\CryptoException;

/**
 * G-Crypto Vault: Authenticated AES-256-GCM encryption in rest with CSPRNG IVs and KMS key-ring rotation.
 */
final class CryptoVault
{
    private const CIPHER = 'aes-256-gcm';
    private const IV_BYTES = 12;
    private const TAG_BYTES = 16;
    private const PREFIX = 'enc:v1';

    /**
     * @var array<string, string>
     */
    private array $keyRing = [];

    /**
     * @param array<string, string> $keyRing Map of keyId => raw 32-byte binary key
     */
    public function __construct(
        array $keyRing,
        private readonly string $activeKeyId,
    ) {
        if ($keyRing === []) {
            throw new CryptoException('Key ring must contain at least one 256-bit key.');
        }

        foreach ($keyRing as $kid => $rawKey) {
            $this->assertValidKey($kid, $rawKey);
            $this->keyRing[$kid] = $rawKey;
        }

        if (!isset($this->keyRing[$this->activeKeyId])) {
            throw new CryptoException(sprintf('Active keyId "%s" is not present in key ring.', $this->activeKeyId));
        }
    }

    public static function fromHexKey(string $hexKey, string $keyId = 'k1'): self
    {
        $bin = @hex2bin(trim($hexKey));
        if ($bin === false) {
            throw new CryptoException('Invalid hexadecimal key provided.');
        }

        return new self([$keyId => $bin], $keyId);
    }

    public static function generateRawKey(): string
    {
        return random_bytes(32);
    }

    /**
     * Encrypts plaintext using AES-256-GCM with the active keyId and a fresh 96-bit CSPRNG IV.
     */
    public function encrypt(string $plaintext, string $aad = ''): string
    {
        $rawKey = $this->keyRing[$this->activeKeyId];
        $iv = random_bytes(self::IV_BYTES);
        $tag = '';

        $ciphertext = openssl_encrypt(
            $plaintext,
            self::CIPHER,
            $rawKey,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            $aad,
            self::TAG_BYTES,
        );

        if ($ciphertext === false || strlen($tag) !== self::TAG_BYTES) {
            throw new CryptoException('AES-256-GCM encryption failed.');
        }

        $packed = base64_encode($iv . $tag . $ciphertext);

        return sprintf('%s:%s:%s', self::PREFIX, $this->activeKeyId, $packed);
    }

    /**
     * Decrypts a versioned envelope, verifying integrity tag and optional AAD via the matching keyId.
     */
    public function decrypt(string $envelope, string $aad = ''): string
    {
        $parts = explode(':', $envelope, 4);
        if (count($parts) !== 4 || ($parts[0] . ':' . $parts[1]) !== self::PREFIX) {
            throw new CryptoException('Malformed encrypted envelope prefix.');
        }

        $keyId = $parts[2];
        $rawKey = $this->keyRing[$keyId] ?? null;
        if ($rawKey === null) {
            throw new CryptoException(sprintf('Unknown decryption keyId "%s".', $keyId));
        }

        $decoded = base64_decode($parts[3], true);
        if ($decoded === false || strlen($decoded) < (self::IV_BYTES + self::TAG_BYTES)) {
            throw new CryptoException('Corrupted encrypted payload.');
        }

        $iv = substr($decoded, 0, self::IV_BYTES);
        $tag = substr($decoded, self::IV_BYTES, self::TAG_BYTES);
        $ciphertext = substr($decoded, self::IV_BYTES + self::TAG_BYTES);

        $plaintext = openssl_decrypt(
            $ciphertext,
            self::CIPHER,
            $rawKey,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            $aad,
        );

        if ($plaintext === false) {
            throw new CryptoException('AES-256-GCM authentication tag mismatch or decryption failure.');
        }

        return $plaintext;
    }

    /**
     * Re-encrypts an existing envelope under the current active keyId for zero-downtime key rotation.
     */
    public function rotateEnvelope(string $envelope, string $aad = ''): string
    {
        $plaintext = $this->decrypt($envelope, $aad);

        return $this->encrypt($plaintext, $aad);
    }

    private function assertValidKey(string $keyId, string $rawKey): void
    {
        if ($keyId === '' || str_contains($keyId, ':')) {
            throw new CryptoException('Key ID must be non-empty and cannot contain colons.');
        }

        if (strlen($rawKey) !== 32) {
            throw new CryptoException(sprintf('Key "%s" must be exactly 32 bytes (256 bits).', $keyId));
        }
    }
}
