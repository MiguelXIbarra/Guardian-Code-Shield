<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian\Throttle;

use Closure;
use SoftwareTech\Guardian\Exceptions\SecurityException;

/**
 * G-Rate Throttle: adaptive reputation-aware sliding-window rate limiter.
 */
final class RateThrottle
{
    private readonly Closure $clock;

    public function __construct(
        private readonly RateStoreInterface $store = new InMemoryRateStore(),
        private readonly int $maxRequests = 60,
        private readonly int $windowSeconds = 60,
        ?callable $clock = null,
    ) {
        $this->clock = $clock !== null ? Closure::fromCallable($clock) : static fn (): int => time();
    }

    /**
     * Evaluates and consumes one request unit for the given subject (e.g., IP or IP+user).
     */
    public function attempt(string $subject): RateLimitDecision
    {
        $now = ($this->clock)();
        $bucket = $this->loadFreshBucket($subject, $now);

        $effectiveLimit = max(1, $this->maxRequests - $bucket['penalty']);
        if ($bucket['count'] >= $effectiveLimit) {
            return new RateLimitDecision(
                allowed: false,
                limit: $effectiveLimit,
                remaining: 0,
                retryAfterSeconds: max(1, $bucket['expires_at'] - $now),
                reputationPenalty: $bucket['penalty'],
            );
        }

        $bucket['count']++;
        $this->store->putBucket($subject, $bucket);

        return new RateLimitDecision(
            allowed: true,
            limit: $effectiveLimit,
            remaining: max(0, $effectiveLimit - $bucket['count']),
            retryAfterSeconds: 0,
            reputationPenalty: $bucket['penalty'],
        );
    }

    /**
     * @throws SecurityException when rate limit is exceeded
     */
    public function checkOrFail(string $subject): RateLimitDecision
    {
        $decision = $this->attempt($subject);
        if (!$decision->allowed) {
            throw new SecurityException(
                message: sprintf(
                    'Rate limit exceeded for "%s". Retry after %d seconds.',
                    $subject,
                    $decision->retryAfterSeconds,
                ),
                category: 'rate_limit',
                httpStatus: 429,
            );
        }

        return $decision;
    }

    /**
     * Applies a reputation penalty to dynamically tighten quota for suspicious subjects.
     */
    public function recordViolation(string $subject, int $penaltyWeight = 10): void
    {
        $now = ($this->clock)();
        $bucket = $this->loadFreshBucket($subject, $now);
        $bucket['penalty'] = min($this->maxRequests - 1, $bucket['penalty'] + max(1, $penaltyWeight));
        $this->store->putBucket($subject, $bucket);
    }

    /**
     * @return array{count: int, expires_at: int, penalty: int}
     */
    private function loadFreshBucket(string $subject, int $now): array
    {
        $existing = $this->store->getBucket($subject);
        if ($existing === null || $existing['expires_at'] <= $now) {
            return [
                'count' => 0,
                'expires_at' => $now + $this->windowSeconds,
                'penalty' => $existing !== null && $existing['expires_at'] > $now - ($this->windowSeconds * 5)
                    ? $existing['penalty']
                    : 0,
            ];
        }

        return $existing;
    }
}
