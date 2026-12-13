<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Database\Internal;

use Componenta\Cycle\Database\BatchDelete;
use Cycle\Database\DatabaseInterface;
use Cycle\Database\Query\DeleteQuery;
use Cycle\Database\Query\SelectQuery;

/** @internal */
final class PreAuthenticationCleanup
{
    public static function expired(
        DatabaseInterface $database,
        string $table,
        string $now,
        int $limit,
    ): int {
        return BatchDelete::byStringId(
            $database,
            $table,
            'uuid',
            $limit,
            static function (SelectQuery $query) use ($now): void {
                $query->where('expires_at', '<=', $now)->orderBy('expires_at', 'ASC');
            },
            recheck: static function (DeleteQuery $query) use ($now): void {
                $query->where('expires_at', '<=', $now);
            },
        );
    }
}
