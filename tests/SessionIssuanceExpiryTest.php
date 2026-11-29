<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Database\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Session\AuthSessionPolicy;
use Componenta\Auth\Session\ConcurrentSessionOverflow;
use Componenta\Auth\Session\Database\CredentialKeyring;
use Componenta\Auth\Session\Database\DatabaseAuthSessionManager;
use Componenta\Auth\Session\Database\Tests\Support\SqliteDatabaseFixture;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\UuidFactory;
use Cycle\Database\DatabaseInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;
use Psr\Log\AbstractLogger;
use Psr\Log\LoggerAwareInterface;

final class SessionIssuanceExpiryTest extends TestCase
{
    /** @return iterable<string, array{string, int, bool}> */
    public static function issuanceDelays(): iterable
    {
        foreach (['insert', 'commit'] as $boundary) {
            yield $boundary . ' before expiry' => [$boundary, 29, true];
            yield $boundary . ' at expiry' => [$boundary, 30, false];
            yield $boundary . ' after expiry' => [$boundary, 31, false];
        }
    }

    #[DataProvider('issuanceDelays')]
    public function testSessionIssuanceCannotReturnExpiredGrant(string $boundary, int $delay, bool $accepted): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $uuids = new UuidFactory();
        $manager = new DatabaseAuthSessionManager($database, $uuids, $clock, new CredentialKeyring('k1', ['k1' => str_repeat('k', 32)]));
        $subject = $uuids->generate();
        $proof = new AuthenticationEvidence(['password']);
        $old = $manager->create($subject, $proof, new AuthSessionPolicy(300, 600));
        $clock->advance('+1 second');
        $driver = $database->getDriver(DatabaseInterface::WRITE);
        self::assertInstanceOf(LoggerAwareInterface::class, $driver);
        $logger = new class($clock, $boundary, $delay) extends AbstractLogger {
            public bool $advanced = false;
            public function __construct(private FrozenClock $clock, private string $boundary, private int $delay) {}
            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $sql = (string) $message;
                $matches = $this->boundary === 'insert'
                    ? str_starts_with($sql, 'INSERT') && str_contains($sql, 'auth_sessions')
                    : $sql === 'Commit transaction';
                if (!$this->advanced && $matches) {
                    $this->advanced = true;
                    $this->clock->advance(sprintf('+%d seconds', $this->delay));
                }
            }
        };
        $driver->setLogger($logger);
        $grant = null;
        $failure = null;
        try {
            $grant = $manager->create($subject, $proof, new AuthSessionPolicy(
                30, 600, 1, ConcurrentSessionOverflow::RevokeOldest,
            ));
        } catch (\RuntimeException $exception) {
            $failure = $exception;
        }

        self::assertTrue($logger->advanced, 'The issuance must cross the delayed database boundary.');
        self::assertSame($accepted, $grant !== null);
        if ($accepted) {
            self::assertNull($failure);
            self::assertNotNull($grant);
            self::assertTrue($manager->isGrantCurrent($grant));
            self::assertNull($manager->resume($old->credential));
        } else {
            self::assertInstanceOf(\RuntimeException::class, $failure);
            self::assertSame('Authentication session expired before issuance completed.', $failure->getMessage());
            self::assertSame($boundary === 'insert', $manager->isGrantCurrent($old));
            self::assertSame($boundary === 'insert' ? 1 : 2, $database->table('auth_sessions')->count());
            self::assertSame($boundary === 'insert' ? 1 : 0, $database->select()->from('auth_sessions')->where('revoked_at', null)->count());
            // The compensated grant must not revive after a clock correction.
            $clock->freeze('2030-01-01T00:00:02Z');
            self::assertSame($boundary === 'insert' ? 1 : 0, count($manager->all($subject)));
        }
    }

    public function testClockFailureAfterCommitCompensatesWithoutConsultingFailedClockAgain(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $failure = new \RuntimeException('Synthetic completion clock failure.');
        $failingClock = new class($clock, $failure) implements ClockInterface {
            public bool $failed = false;
            public function __construct(private FrozenClock $clock, private \RuntimeException $failure) {}
            public function now(): \DateTimeImmutable
            {
                if ($this->failed) {
                    throw $this->failure;
                }
                return $this->clock->now();
            }
        };
        $driver = $database->getDriver(DatabaseInterface::WRITE);
        self::assertInstanceOf(LoggerAwareInterface::class, $driver);
        $driver->setLogger(new class($failingClock) extends AbstractLogger {
            public function __construct(private object $clock) {}
            public function log($level, string|\Stringable $message, array $context = []): void
            {
                if ((string) $message === 'Commit transaction') {
                    $this->clock->failed = true;
                }
            }
        });
        $uuids = new UuidFactory();
        $manager = new DatabaseAuthSessionManager($database, $uuids, $failingClock, new CredentialKeyring('k1', ['k1' => str_repeat('k', 32)]));
        $caught = null;
        try {
            $manager->create($uuids->generate(), new AuthenticationEvidence(['password']), new AuthSessionPolicy(30, 600));
        } catch (\RuntimeException $exception) {
            $caught = $exception;
        }

        self::assertTrue($failingClock->failed);
        self::assertSame($failure, $caught);
        $row = $database->select()->from('auth_sessions')->run()->fetch();
        self::assertIsArray($row);
        self::assertSame('security_event', $row['revocation_reason']);
        self::assertNotNull($row['revoked_at']);
    }
}
