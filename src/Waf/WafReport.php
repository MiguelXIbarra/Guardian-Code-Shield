<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian\Waf;

/**
 * Aggregated result of a G-Shield WAF inspection pass.
 */
final readonly class WafReport
{
    /**
     * @param list<ThreatFinding> $findings
     */
    public function __construct(
        public bool $blocked,
        public array $findings,
    ) {
    }

    public function isClean(): bool
    {
        return $this->findings === [];
    }
}
