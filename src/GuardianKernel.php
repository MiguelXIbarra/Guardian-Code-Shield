<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian;

use SoftwareTech\Guardian\Audit\AuditLedger;
use SoftwareTech\Guardian\Throttle\RateThrottle;
use SoftwareTech\Guardian\Waf\WafFilter;

/**
 * Guardian Code-Shield Kernel: Sequential execution pipeline for Rate Throttle, WAF Filter, and Audit Ledger.
 */
final class GuardianKernel
{
    public function __construct(
        private readonly RateThrottle $throttle = new RateThrottle(),
        private readonly WafFilter $waf = new WafFilter(),
        private readonly AuditLedger $ledger = new AuditLedger(),
    ) {
    }

    public function handle(InspectionRequest $request): InspectionResult
    {
        $subject = $request->ipAddress . '|' . $request->route;
        $rateDecision = $this->throttle->attempt($subject);

        if (!$rateDecision->allowed) {
            $entry = $this->ledger->append(
                event: 'RATE_LIMIT_BLOCKED',
                userId: $request->userId,
                role: $request->role,
                ipAddress: $request->ipAddress,
                userAgent: $request->userAgent,
                payload: ['route' => $request->route, 'retry_after' => $rateDecision->retryAfterSeconds],
            );

            return new InspectionResult(
                allowed: false,
                httpStatus: 429,
                rateLimit: $rateDecision,
                auditEntry: $entry,
                blockReason: 'rate_limit_exceeded',
            );
        }

        $wafReport = $this->waf->inspect([
            'query' => $request->query,
            'body' => $request->body,
            'headers' => $request->headers,
            'cookies' => $request->cookies,
        ]);

        if ($wafReport->blocked) {
            $this->throttle->recordViolation($subject);
            $firstFinding = $wafReport->findings[0];

            $entry = $this->ledger->append(
                event: 'WAF_THREAT_BLOCKED',
                userId: $request->userId,
                role: $request->role,
                ipAddress: $request->ipAddress,
                userAgent: $request->userAgent,
                payload: [
                    'route' => $request->route,
                    'rule_id' => $firstFinding->ruleId,
                    'category' => $firstFinding->category,
                    'field' => $firstFinding->fieldPath,
                ],
            );

            return new InspectionResult(
                allowed: false,
                httpStatus: 403,
                rateLimit: $rateDecision,
                wafReport: $wafReport,
                auditEntry: $entry,
                blockReason: $firstFinding->category,
            );
        }

        $entry = $this->ledger->append(
            event: 'REQUEST_PERMITTED',
            userId: $request->userId,
            role: $request->role,
            ipAddress: $request->ipAddress,
            userAgent: $request->userAgent,
            payload: ['route' => $request->route],
        );

        return new InspectionResult(
            allowed: true,
            httpStatus: 200,
            rateLimit: $rateDecision,
            wafReport: $wafReport,
            auditEntry: $entry,
        );
    }

    public function ledger(): AuditLedger
    {
        return $this->ledger;
    }
}
