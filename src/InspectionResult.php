<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian;

use SoftwareTech\Guardian\Audit\AuditEntry;
use SoftwareTech\Guardian\Throttle\RateLimitDecision;
use SoftwareTech\Guardian\Waf\WafReport;

/**
 * Result returned by GuardianKernel after evaluating all perimeter gates.
 */
final readonly class InspectionResult
{
    public function __construct(
        public bool $allowed,
        public int $httpStatus,
        public RateLimitDecision $rateLimit,
        public ?WafReport $wafReport = null,
        public ?AuditEntry $auditEntry = null,
        public ?string $blockReason = null,
    ) {
    }
}
