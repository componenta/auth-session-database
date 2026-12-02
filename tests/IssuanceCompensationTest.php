<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Database\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Session\AuthSessionPolicy;
use Componenta\Auth\Session\Database\CredentialKeyring;
use Componenta\Auth\Session\Database\DatabaseAuthSessionManager;
use Componenta\Auth\Session\Database\DatabasePreAuthenticationManager;
use Componenta\Auth\Session\Database\Exception\IssuanceCompensationException;
use Componenta\Auth\Session\Database\Tests\Support\SqliteDatabaseFixture;
use Componenta\Identity\UuidFactory;
use Cycle\Database\DatabaseInterface;
use Cycle\Database\Driver\DriverInterface;
use Cycle\Database\Exception\StatementException;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;
use RuntimeException;
use Throwable;

final class IssuanceCompensationTest extends TestCase
{
    /** @return iterable<string, array{bool, bool}> */
    public static function issuanceFailures(): iterable
    {
        yield 'session, compensation succeeds' => [true, false];
        yield 'session, compensation fails' => [true, true];
        yield 'pre-authentication, compensation succeeds' => [false, false];
        yield 'pre-authentication, compensation fails' => [false, true];
    }

    #[DataProvider('issuanceFailures')]
    public function testIssuancePreservesFailureCausesAcrossCompensation(bool $session, bool $compensationFails): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }

        $database = SqliteDatabaseFixture::create();
        if ($compensationFails) {
            $table = $session ? 'auth_sessions' : 'auth_pre_authentication_transactions';
            $action = $session ? 'UPDATE' : 'DELETE';
            $database->execute(
                "CREATE TRIGGER fixture_fail_compensation BEFORE $action ON $table "
                . "BEGIN SELECT RAISE(ABORT, 'fixture compensation write failed'); END",
            );
        }

        $driver = $database->getDriver(DatabaseInterface::WRITE);
        $primary = new RuntimeException('Fixture completion clock failed.');
        $clock = new class($driver, $primary) implements ClockInterface {
            public function __construct(private DriverInterface $driver, private RuntimeException $failure) {}

            public function now(): DateTimeImmutable
            {
                if ($this->driver->getTransactionLevel() === 0) {
                    throw $this->failure;
                }

                return new DateTimeImmutable('2030-01-01T04:05:06.123456Z');
            }
        };
        $uuids = new UuidFactory();
        $keyring = new CredentialKeyring('fixture', ['fixture' => random_bytes(32)]);

        $caught = null;
        try {
            if ($session) {
                (new DatabaseAuthSessionManager($database, $uuids, $clock, $keyring))->create(
                    $uuids->generate(),
                    new AuthenticationEvidence(['password'], ['knowledge']),
                    new AuthSessionPolicy(60, 300),
                );
            } else {
                (new DatabasePreAuthenticationManager($database, $uuids, $clock, $keyring))->create(60);
            }
        } catch (Throwable $failure) {
            $caught = $failure;
        }

        self::assertNotNull($caught);
        self::assertSame(0, $driver->getTransactionLevel());
        if ($compensationFails) {
            self::assertSame(IssuanceCompensationException::class, $caught::class);
            self::assertSame($primary, $caught->getPrevious());
            self::assertInstanceOf(StatementException::class, $caught->cleanupFailure);

            return;
        }

        self::assertSame($primary, $caught);
        if ($session) {
            $row = $database->select()->from('auth_sessions')->run()->fetch();
            self::assertIsArray($row);
            self::assertSame('security_event', $row['revocation_reason']);
            self::assertSame($row['authenticated_at'], $row['revoked_at']);
        } else {
            self::assertSame(0, $database->select()->from('auth_pre_authentication_transactions')->count());
        }
    }
}
