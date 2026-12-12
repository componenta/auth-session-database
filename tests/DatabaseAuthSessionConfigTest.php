<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Database\Tests;

use Componenta\Auth\Session\Database\DatabaseAuthSessionConfig;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class DatabaseAuthSessionConfigTest extends TestCase
{
    public function testTableMayStartWithAnUnderscore(): void
    {
        $config = new DatabaseAuthSessionConfig(sessionTable: '_Sessions_2');

        self::assertSame('_Sessions_2', $config->sessionTable);
    }

    #[TestWith(['sessionTable', ''])]
    #[TestWith(['tombstoneTable', '2history'])]
    #[TestWith(['subjectLockTable', 'tenant.locks'])]
    #[TestWith(['preAuthenticationTable', "requests\n"])]
    #[TestWith(['preAuthenticationAdmissionTable', 'admission-log'])]
    public function testTableNamesAreCheckedBeforeTheTombstoneLifetime(string $field, string $table): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Authentication-session table name is invalid.');

        new DatabaseAuthSessionConfig(...[$field => $table, 'tombstoneTtl' => 0]);
    }
}
