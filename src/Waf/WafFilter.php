<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian\Waf;

use SoftwareTech\Guardian\Exceptions\SecurityException;

/**
 * G-Shield WAF Filter: recursive heuristic inspector for SQLi, XSS/SVG, and Path Traversal / LFI / RFI vectors.
 */
final class WafFilter
{
    /**
     * Table-driven rule matrix grouped by threat category.
     *
     * @var array<string, list<array{id: string, severity: string, pattern: string}>>
     */
    private const RULE_TABLE = [
        'sqli' => [
            [
                'id' => 'SQLI-001',
                'severity' => 'critical',
                'pattern' => '/\bunion\b(?:\s+\ball\b)?\s+\bselect\b/i',
            ],
            [
                'id' => 'SQLI-002',
                'severity' => 'critical',
                'pattern' => '/\b(?:sleep|benchmark|waitfor\s+delay|pg_sleep)\s*\(/i',
            ],
            [
                'id' => 'SQLI-003',
                'severity' => 'high',
                'pattern' => '/(?:[\'"]\s*(?:or|and)\s*[\'"]?\w+[\'"]?\s*=\s*[\'"]?\w+[\'"]?|\bor\s+1\s*=\s*1\b)/i',
            ],
            [
                'id' => 'SQLI-004',
                'severity' => 'critical',
                'pattern' => '/;\s*(?:drop|truncate|alter|delete|insert|update)\s+(?:table|database|into|from)\b/i',
            ],
            [
                'id' => 'SQLI-005',
                'severity' => 'medium',
                'pattern' => '/(?:[\'"\)]\s*--\s*$|\/\*!?\d*|\binto\s+outfile\b|\bload_file\s*\()/im',
            ],
        ],
        'xss' => [
            [
                'id' => 'XSS-001',
                'severity' => 'critical',
                'pattern' => '/<\s*\/?\s*script\b[^>]*>/i',
            ],
            [
                'id' => 'XSS-002',
                'severity' => 'high',
                'pattern' => '/<\s*(?:svg|iframe|object|embed|img)\b[^>]*\bon[a-z]+\s*=/i',
            ],
            [
                'id' => 'XSS-003',
                'severity' => 'high',
                'pattern' => '/\bon(?:error|load|mouseover|focus|click|animationstart)\s*=\s*[\'"`]?[^\s>]+/i',
            ],
            [
                'id' => 'XSS-004',
                'severity' => 'high',
                'pattern' => '/(?:javascript|vbscript)\s*:|data\s*:\s*text\/html/i',
            ],
        ],
        'lfi_rfi' => [
            [
                'id' => 'LFI-001',
                'severity' => 'critical',
                'pattern' => '/(?:\.\.[\/\\\\]){1,}/',
            ],
            [
                'id' => 'LFI-002',
                'severity' => 'critical',
                'pattern' => '/(?:php|phar|expect|zip|glob):\/\/|\x00/i',
            ],
            [
                'id' => 'LFI-003',
                'severity' => 'high',
                'pattern' => '/(?:\/etc\/passwd|\/proc\/self\/environ|boot\.ini|win\.ini)/i',
            ],
        ],
    ];

    /**
     * @param list<string> $enabledCategories
     */
    public function __construct(
        private readonly array $enabledCategories = ['sqli', 'xss', 'lfi_rfi'],
        private readonly int $maxDepth = 16,
    ) {
    }

    /**
     * Inspects an arbitrary nested request payload without throwing.
     *
     * @param array<string|int, mixed> $payload
     */
    public function inspect(array $payload): WafReport
    {
        $findings = [];
        $this->scanNode($payload, '', 0, $findings);

        return new WafReport(
            blocked: $findings !== [],
            findings: $findings,
        );
    }

    /**
     * Inspects the payload and throws SecurityException on the first blocked violation.
     *
     * @param array<string|int, mixed> $payload
     * @throws SecurityException
     */
    public function assertSafe(array $payload): void
    {
        $report = $this->inspect($payload);
        if (!$report->blocked) {
            return;
        }

        $first = $report->findings[0];
        throw new SecurityException(
            message: sprintf(
                'Blocked %s vector (%s) at "%s".',
                strtoupper($first->category),
                $first->ruleId,
                $first->fieldPath,
            ),
            category: $first->category,
            httpStatus: 403,
        );
    }

    /**
     * @param list<ThreatFinding> $findings
     */
    private function scanNode(mixed $node, string $path, int $depth, array &$findings): void
    {
        if ($depth > $this->maxDepth) {
            $findings[] = new ThreatFinding(
                category: 'dos_nesting',
                ruleId: 'WAF-DEPTH-001',
                fieldPath: $path !== '' ? $path : '$',
                severity: 'high',
                matchedSample: 'depth>' . $this->maxDepth,
            );
            return;
        }

        if (is_array($node)) {
            foreach ($node as $key => $value) {
                $childPath = $path === '' ? (string) $key : $path . '.' . $key;
                if (is_string($key)) {
                    $this->scanString($key, $childPath . '[key]', $findings);
                }
                $this->scanNode($value, $childPath, $depth + 1, $findings);
            }
            return;
        }

        if (is_string($node)) {
            $this->scanString($node, $path !== '' ? $path : '$', $findings);
        }
    }

    /**
     * @param list<ThreatFinding> $findings
     */
    private function scanString(string $raw, string $fieldPath, array &$findings): void
    {
        if ($raw === '') {
            return;
        }

        $normalized = $this->normalizeCandidate($raw);

        foreach ($this->enabledCategories as $category) {
            $rules = self::RULE_TABLE[$category] ?? [];
            foreach ($rules as $rule) {
                if (preg_match($rule['pattern'], $normalized, $matches) === 1) {
                    $findings[] = new ThreatFinding(
                        category: $category,
                        ruleId: $rule['id'],
                        fieldPath: $fieldPath,
                        severity: $rule['severity'],
                        matchedSample: mb_substr($matches[0], 0, 80),
                    );
                }
            }
        }
    }

    private function normalizeCandidate(string $input): string
    {
        $current = $input;
        for ($i = 0; $i < 3; $i++) {
            $decoded = rawurldecode($current);
            if ($decoded === $current) {
                break;
            }
            $current = $decoded;
        }

        return html_entity_decode($current, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }
}
