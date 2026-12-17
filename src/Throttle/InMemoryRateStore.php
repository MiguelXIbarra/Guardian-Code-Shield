<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian\Throttle;

/**
 * Process-local rate-limit store suitable for unit tests and single-worker runtimes.
 */
final class InMemoryRateStore implements RateStoreInterface
{
    /**
     * @var array<string, array{count: int, expires_at: int, penalty: int}>
     */
    private array $buckets = [];

    public function getBucket(string $key): ?array
    {
        return $this->buckets[$key] ?? null;
    }

    public function putBucket(string $key, array $bucket): void
    {
        $this->buckets[$key] = $bucket;
    }
}
