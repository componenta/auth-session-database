<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Database\Internal;

use Cycle\Database\DatabaseInterface;

/** @internal */
final class PreAuthenticationCleanup
{
    public static function expired(
        DatabaseInterface $database,
        string $table,
        string $now,
        int $limit,
    ): int {
        $rows = $database->select('uuid')->withDriver(
            $database->getDriver(DatabaseInterface::WRITE),
            $database->getPrefix(),
        )
            ->from($table)
            ->where('expires_at', '<=', $now)
            ->orderBy('expires_at', 'ASC')
            ->limit($limit)
            ->run()
            ->fetchAll();

        $uuids = [];

        foreach ($rows as $row) {
            if (is_array($row) && is_string($row['uuid'] ?? null)) {
                $uuids[] = $row['uuid'];
            }
        }

        return $uuids === []
            ? 0
            : $database->delete($table)
                ->where('uuid', 'IN', $uuids)
                ->where('expires_at', '<=', $now)
                ->run();
    }
}
