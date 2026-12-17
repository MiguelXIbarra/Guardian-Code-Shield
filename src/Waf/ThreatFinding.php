<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian\Waf;

/**
 * Immutable descriptor of a single threat signature matched inside a request payload.
 */
final readonly class ThreatFinding
{
    public function __construct(
        public string $category,
        public string $ruleId,
        public string $fieldPath,
        public string $severity,
        public string $matchedSample,
    ) {
    }
}
