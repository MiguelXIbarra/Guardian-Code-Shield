<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian\Exceptions;

use RuntimeException;

/**
 * Thrown when a defensive security gate blocks an incoming request or operation.
 */
final class SecurityException extends RuntimeException
{
    public function __construct(
        string $message,
        public readonly string $category = 'security_violation',
        public readonly int $httpStatus = 403,
        int $code = 0,
    ) {
        parent::__construct($message, $code);
    }
}
