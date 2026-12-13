<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Database;

use Componenta\Auth\Session\Database\Internal\PreAuthenticationCleanup;
use Componenta\Clock\UtcDateTimeCodec;
use Componenta\Cycle\Database\BatchDelete;
use Cycle\Database\DatabaseInterface;
use Cycle\Database\Query\SelectQuery;
use Cycle\Database\Query\DeleteQuery;
use Psr\Clock\ClockInterface;

final readonly class DatabaseAuthSessionHousekeeper
{
    public function __construct(
        private DatabaseInterface $database,
        private ClockInterface $clock,
        private DatabaseAuthSessionConfig $config = new DatabaseAuthSessionConfig(),
    ) {}

    public function cleanup(int $limit = 1000): int
    {
        if ($limit < 1 || $limit > 10_000) {
            throw new \InvalidArgumentException(
                'Cleanup limit must be between 1 and 10000.',
            );
        }

        $now = UtcDateTimeCodec::format($this->clock->now());
        $deleted = PreAuthenticationCleanup::expired(
            $this->database,
            $this->config->preAuthenticationTable,
            $now,
            $limit,
        );

        if ($deleted >= $limit) {
            return $deleted;
        }

        $expired = static function (SelectQuery|DeleteQuery $query) use ($now): void {
            $query->where('expires_at', '<=', $now);
        };
        $deleted += BatchDelete::byStringId(
            $this->database,
            $this->config->tombstoneTable,
            'credential_hash',
            $limit - $deleted,
            $expired,
            recheck: $expired,
        );

        if ($deleted >= $limit) {
            return $deleted;
        }

        // Activity or reauthentication may have renewed a selected row.
        $inactive = static function (SelectQuery|DeleteQuery $query) use ($now): void {
            $query->where('revoked_at', '!=', null)
                ->orWhere('idle_expires_at', '<=', $now)
                ->orWhere('absolute_expires_at', '<=', $now);
        };

        return $deleted + BatchDelete::byStringId(
            $this->database,
            $this->config->sessionTable,
            'uuid',
            $limit - $deleted,
            $inactive,
            recheck: $inactive,
        );
    }
}
