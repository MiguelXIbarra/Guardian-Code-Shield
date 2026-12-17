<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian\Throttle;

/**
 * Backing store contract for G-Rate Throttle (in-memory for tests/single-node, Redis for distributed clusters).
 */
interface RateStoreInterface
{
    /**
     * @return array{count: int, expires_at: int, penalty: int}|null
     */
    public function getBucket(string $key): ?array;

    /**
     * @param array{count: int, expires_at: int, penalty: int} $bucket
     */
    public function putBucket(string $key, array $bucket): void;
}
