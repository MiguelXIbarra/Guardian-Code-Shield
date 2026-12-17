<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian\Audit;

use DateTimeImmutable;
use DateTimeZone;

/**
 * G-Audit Ledger: Tamper-evident append-only audit log backed by a SHA-256 hash chain.
 */
final class AuditLedger
{
    public const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

    /**
     * @var list<AuditEntry>
     */
    private array $entries = [];

    /**
     * @param list<AuditEntry> $initialEntries
     */
    public function __construct(array $initialEntries = [])
    {
        $this->entries = array_values($initialEntries);
    }

    /**
     * @param array<string, mixed> $payload
     */
    public function append(
        string $event,
        string $userId,
        string $role,
        string $ipAddress,
        string $userAgent,
        array $payload = [],
        ?string $id = null,
        ?string $timestampUtc = null,
    ): AuditEntry {
        $prevHash = $this->entries === []
            ? self::GENESIS_HASH
            : $this->entries[count($this->entries) - 1]->recordHash;

        $entryId = $id ?? bin2hex(random_bytes(16));
        $ts = $timestampUtc ?? (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.u\Z');
        $canonicalPayload = self::canonicalizePayload($payload);

        $recordHash = self::computeHash(
            id: $entryId,
            timestampUtc: $ts,
            userId: $userId,
            role: $role,
            ipAddress: $ipAddress,
            userAgent: $userAgent,
            event: $event,
            canonicalPayload: $canonicalPayload,
            previousHash: $prevHash,
        );

        $entry = new AuditEntry(
            id: $entryId,
            timestampUtc: $ts,
            userId: $userId,
            role: $role,
            ipAddress: $ipAddress,
            userAgent: $userAgent,
            event: $event,
            payload: $payload,
            previousHash: $prevHash,
            recordHash: $recordHash,
        );

        $this->entries[] = $entry;

        return $entry;
    }

    /**
     * @return list<AuditEntry>
     */
    public function all(): array
    {
        return $this->entries;
    }

    /**
     * Verifies link continuity and cryptographic signature across every block in the ledger.
     */
    public function verifyIntegrity(): LedgerVerificationResult
    {
        $expectedPrev = self::GENESIS_HASH;

        foreach ($this->entries as $idx => $entry) {
            if (!hash_equals($expectedPrev, $entry->previousHash)) {
                return new LedgerVerificationResult(
                    valid: false,
                    checkedEntries: $idx + 1,
                    brokenIndex: $idx,
                    reason: 'Broken previousHash link detected.',
                );
            }

            $expectedRecordHash = self::computeHash(
                id: $entry->id,
                timestampUtc: $entry->timestampUtc,
                userId: $entry->userId,
                role: $entry->role,
                ipAddress: $entry->ipAddress,
                userAgent: $entry->userAgent,
                event: $entry->event,
                canonicalPayload: self::canonicalizePayload($entry->payload),
                previousHash: $entry->previousHash,
            );

            if (!hash_equals($expectedRecordHash, $entry->recordHash)) {
                return new LedgerVerificationResult(
                    valid: false,
                    checkedEntries: $idx + 1,
                    brokenIndex: $idx,
                    reason: 'Record content hash mismatch (tampering detected).',
                );
            }

            $expectedPrev = $entry->recordHash;
        }

        return new LedgerVerificationResult(
            valid: true,
            checkedEntries: count($this->entries),
        );
    }

    /**
     * @param array<string, mixed> $payload
     */
    private static function canonicalizePayload(array $payload): string
    {
        $sorted = self::sortRecursive($payload);

        return json_encode($sorted, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    private static function sortRecursive(mixed $value): mixed
    {
        if (!is_array($value)) {
            return $value;
        }

        if (!array_is_list($value)) {
            ksort($value);
        }

        foreach ($value as $k => $v) {
            $value[$k] = self::sortRecursive($v);
        }

        return $value;
    }

    private static function computeHash(
        string $id,
        string $timestampUtc,
        string $userId,
        string $role,
        string $ipAddress,
        string $userAgent,
        string $event,
        string $canonicalPayload,
        string $previousHash,
    ): string {
        $material = implode('|', [
            $id,
            $timestampUtc,
            $userId,
            $role,
            $ipAddress,
            $userAgent,
            $event,
            $canonicalPayload,
            $previousHash,
        ]);

        return hash('sha256', $material);
    }
}
