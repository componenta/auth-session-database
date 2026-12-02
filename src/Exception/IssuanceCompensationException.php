<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Database\Exception;

use RuntimeException;
use Throwable;

final class IssuanceCompensationException extends RuntimeException
{
    public function __construct(Throwable $issuanceFailure, public readonly Throwable $cleanupFailure)
    {
        parent::__construct('Authentication issuance compensation failed.', previous: $issuanceFailure);
    }
}
