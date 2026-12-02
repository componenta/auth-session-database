<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Database\Tests;

use Componenta\Auth\Session\Database\CredentialKeyring;
use Componenta\Auth\Session\Database\DatabaseAuthSessionConfig;
use Componenta\Auth\Session\Database\DatabaseAuthSessionHousekeeper;
use Componenta\Auth\Session\Database\DatabasePreAuthenticationManager;
use Componenta\Auth\Session\Database\Tests\Support\SqliteDatabaseFixture;
use Componenta\Auth\Session\Exception\PreAuthenticationLimitExceeded;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\UuidFactory;
use Cycle\Database\Config\SQLite\FileConnectionConfig;
use Cycle\Database\Config\SQLiteDriverConfig;
use Cycle\Database\Database;
use Cycle\Database\DatabaseInterface;
use Cycle\Database\Driver\SQLite\SQLiteDriver;
use PHPUnit\Framework\TestCase;

final class PreAuthenticationAdmissionTest extends TestCase
{
    protected function setUp(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
    }

    public function testRateLimitIsSharedAcrossConnectionsAndDoesNotInterruptConsumption(): void
    {
        $file = tempnam(sys_get_temp_dir(), 'auth-pre-limit-');
        self::assertIsString($file);
        $firstDriver = SQLiteDriver::create(new SQLiteDriverConfig(connection: new FileConnectionConfig($file)));
        $secondDriver = SQLiteDriver::create(new SQLiteDriverConfig(connection: new FileConnectionConfig($file)));

        try {
            $database = SqliteDatabaseFixture::create($firstDriver);
            $clock = $this->clock();
            $config = new DatabaseAuthSessionConfig(preAuthenticationRequestsPerMinute: 1);
            $first = $this->manager($database, $clock, $config);
            $second = $this->manager(new Database('secondary', '', $secondDriver), $clock, $config);
            $grant = $first->create();

            self::assertNotNull($second->consume($grant->credential, $grant->requestToken));
            $this->assertLimit($second, false, 60);
            self::assertSame(0, $database->table($config->preAuthenticationTable)->count());

            $clock->advance('+60 seconds');
            $replacement = $second->create();
            self::assertNotNull($first->verify($replacement->credential, $replacement->requestToken));
        } finally {
            $firstDriver->disconnect();
            $secondDriver->disconnect();
            unlink($file);
        }
    }

    public function testExistingTransactionRetainsItsGrantAndUsesStorageCapacityAfterMigration(): void
    {
        $database = SqliteDatabaseFixture::create();
        $clock = $this->clock();
        $config = new DatabaseAuthSessionConfig(
            preAuthenticationMaximumTransactions: 1,
            preAuthenticationRequestsPerMinute: 2,
        );
        $manager = $this->manager($database, $clock, $config);
        $old = $manager->create();
        $database->execute('DROP TABLE auth_pre_authentication_admission');
        $migration = file_get_contents(dirname(__DIR__) . '/resources/migrations/pre-authentication-admission-sqlite.sql');
        self::assertIsString($migration);

        $this->applyMigration($database, $migration);

        $this->assertLimit($manager, true, 1);
        self::assertSame(1, $database->table($config->preAuthenticationTable)->count());
        self::assertNotNull($manager->consume($old->credential, $old->requestToken));
        $replacement = $manager->create();

        $this->applyMigration($database, $migration);

        $this->assertLimit($manager, false, 60);
        self::assertNotNull($manager->verify($replacement->credential, $replacement->requestToken));
    }

    public function testExpiredTransactionFreesCapacityDuringIssuance(): void
    {
        $database = SqliteDatabaseFixture::create();
        $clock = $this->clock();
        $config = new DatabaseAuthSessionConfig(preAuthenticationMaximumTransactions: 1);
        $manager = $this->manager($database, $clock, $config);
        $expired = $manager->create(ttlSeconds: 30);
        $clock->advance('+30 seconds');

        $replacement = $manager->create();

        self::assertSame(1, $database->table($config->preAuthenticationTable)->count());
        self::assertNull($manager->verify($expired->credential, $expired->requestToken));
        self::assertNotNull($manager->verify($replacement->credential, $replacement->requestToken));
    }

    public function testHousekeeperCountsExpiredPreAuthenticationInItsDeletionBudget(): void
    {
        $database = SqliteDatabaseFixture::create();
        $clock = $this->clock();
        $config = new DatabaseAuthSessionConfig();
        $manager = $this->manager($database, $clock, $config);
        $manager->create(ttlSeconds: 30);
        $manager->create(ttlSeconds: 30);
        $current = $manager->create(ttlSeconds: 60);
        $housekeeper = new DatabaseAuthSessionHousekeeper($database, $clock, $config);
        $clock->advance('+30 seconds');

        self::assertSame(1, $housekeeper->cleanup(limit: 1));
        self::assertSame(2, $database->table($config->preAuthenticationTable)->count());
        self::assertSame(1, $housekeeper->cleanup(limit: 1));
        self::assertSame(0, $housekeeper->cleanup(limit: 1));
        self::assertNotNull($manager->verify($current->credential, $current->requestToken));
    }

    private function assertLimit(DatabasePreAuthenticationManager $manager, bool $capacity, int $retryAfter): void
    {
        try {
            $manager->create();
            self::fail('A transaction could be issued beyond the configured admission limit.');
        } catch (PreAuthenticationLimitExceeded $exception) {
            self::assertSame($capacity, $exception->capacityExceeded);
            self::assertSame($retryAfter, $exception->retryAfter);
        }
    }

    private function applyMigration(DatabaseInterface $database, string $sql): void
    {
        foreach (array_filter(array_map('trim', explode(';', $sql))) as $statement) {
            $database->execute($statement);
        }
    }

    private function clock(): FrozenClock
    {
        return new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
    }

    private function manager(
        DatabaseInterface $database,
        FrozenClock $clock,
        DatabaseAuthSessionConfig $config,
    ): DatabasePreAuthenticationManager {
        return new DatabasePreAuthenticationManager(
            $database,
            new UuidFactory(),
            $clock,
            new CredentialKeyring('test', ['test' => str_repeat('k', 32)]),
            $config,
        );
    }
}
