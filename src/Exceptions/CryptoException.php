<?php

declare(strict_types=1);

namespace SoftwareTech\Guardian\Exceptions;

use RuntimeException;

/**
 * Thrown when cryptographic key validation, encryption, or decryption fails.
 */
final class CryptoException extends RuntimeException
{
}
