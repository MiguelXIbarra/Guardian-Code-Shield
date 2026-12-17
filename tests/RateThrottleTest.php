<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian\Tests;

use PHPUnit\Framework\TestCase;
use SoftwareTech\Guardian\Exceptions\SecurityException;
use SoftwareTech\Guardian\Throttle\InMemoryRateStore;
use SoftwareTech\Guardian\Throttle\RateThrottle;

final class RateThrottleTest extends TestCase
{
    public function testAllowsWithinQuotaAndBlocksWhenExceededThenResetsAfterWindow(): void
    {
        $now = 1_700_000_000;
        $throttle = new RateThrottle(
            store: new InMemoryRateStore(),
            maxRequests: 3,
            windowSeconds: 60,
            clock: static function () use (&$now): int {
                return $now;
            },
        );

        self::assertTrue($throttle->attempt('198.51.100.5')->allowed);
        self::assertTrue($throttle->attempt('198.51.100.5')->allowed);
        $third = $throttle->attempt('198.51.100.5');
        self::assertTrue($third->allowed);
        self::assertSame(0, $third->remaining);

        $blocked = $throttle->attempt('198.51.100.5');
        self::assertFalse($blocked->allowed);
        self::assertSame(60, $blocked->retryAfterSeconds);

        $now += 61;
        self::assertTrue($throttle->attempt('198.51.100.5')->allowed);
    }

    public function testAppliesAdaptiveReputationPenaltyAndThrowsOnCheckOrFail(): void
    {
        $throttle = new RateThrottle(
            store: new InMemoryRateStore(),
            maxRequests: 5,
            windowSeconds: 60,
        );

        $throttle->recordViolation('203.0.113.99', penaltyWeight: 3);
        $first = $throttle->attempt('203.0.113.99');
        self::assertTrue($first->allowed);
        self::assertSame(2, $first->limit);
        self::assertSame(3, $first->reputationPenalty);

        self::assertTrue($throttle->attempt('203.0.113.99')->allowed);

        $this->expectException(SecurityException::class);
        $throttle->checkOrFail('203.0.113.99');
    }
}
