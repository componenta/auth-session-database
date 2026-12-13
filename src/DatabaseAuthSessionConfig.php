<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Database;

use Componenta\Clock\UtcDateTimeCodec;
use Componenta\Cycle\Database\TableName;

final readonly class DatabaseAuthSessionConfig
{
    public const string DATE_FORMAT = UtcDateTimeCodec::FORMAT;

    public function __construct(
        public string $sessionTable = 'auth_sessions',
        public string $tombstoneTable = 'auth_session_credential_tombstones',
        public string $subjectLockTable = 'auth_session_subject_locks',
        public string $preAuthenticationTable = 'auth_pre_authentication_transactions',
        public int $tombstoneTtl = 120,
        public string $preAuthenticationAdmissionTable = 'auth_pre_authentication_admission',
        public int $preAuthenticationMaximumTransactions = 10_000,
        public int $preAuthenticationRequestsPerMinute = 600,
    ) {
        foreach ([
            $this->sessionTable,
            $this->tombstoneTable,
            $this->subjectLockTable,
            $this->preAuthenticationTable,
            $this->preAuthenticationAdmissionTable,
        ] as $identifier) {
            if (!TableName::isSimple($identifier)) {
                throw new \InvalidArgumentException(
                    'Authentication-session table name is invalid.',
                );
            }
        }

        if ($this->tombstoneTtl < 1 || $this->tombstoneTtl > 3600) {
            throw new \InvalidArgumentException(
                'Credential tombstone TTL must be between 1 and 3600 seconds.',
            );
        }

        if (
            $this->preAuthenticationMaximumTransactions < 1
            || $this->preAuthenticationMaximumTransactions > 100_000
        ) {
            throw new \InvalidArgumentException('Pre-authentication storage capacity must be between 1 and 100000.');
        }

        if (
            $this->preAuthenticationRequestsPerMinute < 1
            || $this->preAuthenticationRequestsPerMinute > 100_000
        ) {
            throw new \InvalidArgumentException('Pre-authentication requests per minute must be between 1 and 100000.');
        }
    }
}
