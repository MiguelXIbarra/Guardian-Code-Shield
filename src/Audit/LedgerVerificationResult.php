<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian\Audit;

/**
 * Result of verifying the SHA-256 cryptographic hash chain of an AuditLedger.
 */
final readonly class LedgerVerificationResult
{
    public function __construct(
        public bool $valid,
        public int $checkedEntries,
        public ?int $brokenIndex = null,
        public ?string $reason = null,
    ) {
    }
}
