<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian\Audit;

/**
 * Immutable cryptographic block in G-Audit Ledger.
 */
final readonly class AuditEntry
{
    /**
     * @param array<string, mixed> $payload
     */
    public function __construct(
        public string $id,
        public string $timestampUtc,
        public string $userId,
        public string $role,
        public string $ipAddress,
        public string $userAgent,
        public string $event,
        public array $payload,
        public string $previousHash,
        public string $recordHash,
    ) {
    }
}
