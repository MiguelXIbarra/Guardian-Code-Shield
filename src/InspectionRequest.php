<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian;

/**
 * Normalized inbound request context inspected by GuardianKernel.
 */
final readonly class InspectionRequest
{
    /**
     * @param array<string, mixed> $query
     * @param array<string, mixed> $body
     * @param array<string, string> $headers
     * @param array<string, string> $cookies
     */
    public function __construct(
        public string $ipAddress,
        public string $userAgent = '',
        public string $userId = 'anonymous',
        public string $role = 'guest',
        public string $route = '/',
        public array $query = [],
        public array $body = [],
        public array $headers = [],
        public array $cookies = [],
    ) {
    }
}
