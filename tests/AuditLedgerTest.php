<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian\Tests;

use PHPUnit\Framework\TestCase;
use SoftwareTech\Guardian\Audit\AuditEntry;
use SoftwareTech\Guardian\Audit\AuditLedger;

final class AuditLedgerTest extends TestCase
{
    public function testMaintainsValidSha256HashChainAndDetectsTampering(): void
    {
        $ledger = new AuditLedger();
        $e1 = $ledger->append('PAYMENT_APPROVED', 'usr_1', 'admin', '192.0.2.10', 'Agent/1.0', ['amount' => 15000]);
        $e2 = $ledger->append('ASSET_UPLOADED', 'usr_2', 'dev', '192.0.2.11', 'Agent/1.0', ['sha256' => 'abc123']);

        self::assertSame(AuditLedger::GENESIS_HASH, $e1->previousHash);
        self::assertSame($e1->recordHash, $e2->previousHash);
        self::assertTrue($ledger->verifyIntegrity()->valid);

        // Simulate silent database row tampering on entry #1
        $tamperedEntry1 = new AuditEntry(
            id: $e1->id,
            timestampUtc: $e1->timestampUtc,
            userId: $e1->userId,
            role: $e1->role,
            ipAddress: $e1->ipAddress,
            userAgent: $e1->userAgent,
            event: $e1->event,
            payload: ['amount' => 1],
            previousHash: $e1->previousHash,
            recordHash: $e1->recordHash,
        );

        $tamperedLedger = new AuditLedger([$tamperedEntry1, $e2]);
        $result = $tamperedLedger->verifyIntegrity();

        self::assertFalse($result->valid);
        self::assertSame(0, $result->brokenIndex);
    }
}
