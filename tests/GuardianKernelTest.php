<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian\Tests;

use PHPUnit\Framework\TestCase;
use SoftwareTech\Guardian\Audit\AuditLedger;
use SoftwareTech\Guardian\GuardianKernel;
use SoftwareTech\Guardian\InspectionRequest;
use SoftwareTech\Guardian\Throttle\InMemoryRateStore;
use SoftwareTech\Guardian\Throttle\RateThrottle;
use SoftwareTech\Guardian\Waf\WafFilter;

final class GuardianKernelTest extends TestCase
{
    public function testPermitsCleanRequestThenBlocksWafAndPenalizesThrottle(): void
    {
        $throttle = new RateThrottle(new InMemoryRateStore(), maxRequests: 15, windowSeconds: 60);
        $kernel = new GuardianKernel($throttle, new WafFilter(), new AuditLedger());

        $ok = $kernel->handle(new InspectionRequest(
            ipAddress: '203.0.113.50',
            userAgent: 'ST-Client/1.0',
            userId: 'usr_10',
            role: 'client_b2b',
            route: '/portal/proyecto/1',
            query: ['tab' => 'milestones'],
        ));

        self::assertTrue($ok->allowed);
        self::assertSame(200, $ok->httpStatus);

        $blocked = $kernel->handle(new InspectionRequest(
            ipAddress: '203.0.113.50',
            userAgent: 'sqlmap',
            userId: 'anonymous',
            role: 'guest',
            route: '/portal/proyecto/1',
            body: ['filter' => "' OR 1=1-- "],
        ));

        self::assertFalse($blocked->allowed);
        self::assertSame(403, $blocked->httpStatus);
        self::assertSame('sqli', $blocked->blockReason);

        $verification = $kernel->ledger()->verifyIntegrity();
        self::assertTrue($verification->valid);
        self::assertSame(2, $verification->checkedEntries);
    }
}
