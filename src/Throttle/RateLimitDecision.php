<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian\Throttle;

/**
 * Result of evaluating an incoming request against G-Rate Throttle.
 */
final readonly class RateLimitDecision
{
    public function __construct(
        public bool $allowed,
        public int $limit,
        public int $remaining,
        public int $retryAfterSeconds,
        public int $reputationPenalty,
    ) {
    }
}
