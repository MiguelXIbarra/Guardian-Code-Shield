<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian\Tests;

use PHPUnit\Framework\TestCase;
use SoftwareTech\Guardian\Exceptions\SecurityException;
use SoftwareTech\Guardian\Waf\WafFilter;

final class WafFilterTest extends TestCase
{
    public function testAllowsCleanBusinessPayloads(): void
    {
        $waf = new WafFilter();
        $report = $waf->inspect([
            'company' => 'Industrias del Norte S.A. de C.V.',
            'notes' => 'Proyecto fase 1 - entrega de arquitectura & presupuesto ($25,000 MXN).',
            'nested' => ['rfc' => 'INO210510ABC', 'currency' => 'MXN'],
        ]);

        self::assertFalse($report->blocked);
        self::assertTrue($report->isClean());
    }

    public function testBlocksSqlInjectionIncludingUrlEncodedPayloads(): void
    {
        $waf = new WafFilter();
        $report = $waf->inspect([
            'search' => '1%20UNION%20ALL%20SELECT%20password%20FROM%20users',
            'delay' => "admin' AND SLEEP(5)-- ",
        ]);

        self::assertTrue($report->blocked);
        self::assertSame('sqli', $report->findings[0]->category);
    }

    public function testBlocksXssAndMaliciousSvgVectors(): void
    {
        $waf = new WafFilter();
        $report = $waf->inspect([
            'bio' => '<svg onload="alert(1)">',
            'redirect' => 'javascript:alert(document.cookie)',
        ]);

        self::assertTrue($report->blocked);
        $categories = array_map(static fn ($f) => $f->category, $report->findings);
        self::assertContains('xss', $categories);
    }

    public function testBlocksPathTraversalAndPhpStreamWrappersAndThrowsOnAssertSafe(): void
    {
        $waf = new WafFilter();

        $this->expectException(SecurityException::class);
        $waf->assertSafe([
            'template' => '%2e%2e%2f%2e%2e%2fetc/passwd',
            'include' => 'php://input',
        ]);
    }

    public function testBlocksExcessivePayloadNestingDepth(): void
    {
        $waf = new WafFilter(maxDepth: 3);
        $deep = ['a' => ['b' => ['c' => ['d' => 'safe']]]];
        $report = $waf->inspect($deep);

        self::assertTrue($report->blocked);
        self::assertSame('dos_nesting', $report->findings[0]->category);
    }
}
