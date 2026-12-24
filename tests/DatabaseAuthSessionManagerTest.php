<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Database\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Session\AssuranceRequirement;
use Componenta\Auth\Session\AuthSession;
use Componenta\Auth\Session\AuthSessionGrant;
use Componenta\Auth\Session\AuthSessionPolicy;
use Componenta\Auth\Session\Database\CredentialKeyring;
use Componenta\Auth\Session\Database\DatabaseAuthSessionManager;
use Componenta\Auth\Session\Database\Tests\Support\SqliteDatabaseFixture;
use Componenta\Auth\Session\Exception\ConcurrentSessionLimitExceeded;
use Componenta\Auth\Session\RevocationReason;
use Componenta\Auth\Session\RotationReason;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\UuidFactory;
use Cycle\Database\DatabaseInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;
use Psr\Log\AbstractLogger;
use Psr\Log\LoggerAwareInterface;

final class DatabaseAuthSessionManagerTest extends TestCase
{
    public function testRejectNewPreservesTheCurrentGrantUntilItsSlotIsReleased(): void
    {
        self::requireSqlite();
        $manager = self::manager(SqliteDatabaseFixture::create());
        $subject = (new UuidFactory())->generate();
        $evidence = new AuthenticationEvidence(['password']);
        $policy = new AuthSessionPolicy(60, 300, maximumConcurrentSessions: 1);
        $first = $manager->create($subject, $evidence, $policy);

        try {
            $manager->create($subject, $evidence, $policy);
            self::fail('A second session should exceed the concurrent session limit.');
        } catch (ConcurrentSessionLimitExceeded) {
            self::assertTrue($manager->isGrantCurrent($first));
            self::assertCount(1, $manager->all($subject));
        }

        $manager->revokeGrant($first, RevocationReason::Logout);
        $next = $manager->create($subject, $evidence, $policy);
        self::assertTrue($manager->isGrantCurrent($next));
        self::assertFalse($manager->isGrantCurrent($first));
    }

    public function testGrantAndStoredMetadataShareOneSnapshotDuringIssuance(): void
    {
        self::requireSqlite();
        $device = 'Desktop';
        $database = SqliteDatabaseFixture::create();
        $driver = $database->getDriver(DatabaseInterface::WRITE);
        self::assertInstanceOf(LoggerAwareInterface::class, $driver);
        $driver->setLogger(new class($device) extends AbstractLogger {
            public function __construct(private string &$device) {}

            public function log($level, string|\Stringable $message, array $context = []): void
            {
                if (str_starts_with((string) $message, 'INSERT') && str_contains((string) $message, 'auth_sessions')) {
                    $this->device = 'Mobile';
                }
            }
        });
        $ids = new UuidFactory();
        $manager = new DatabaseAuthSessionManager(
            $database,
            $ids,
            new FrozenClock('2030-01-01T00:00:00Z', 'UTC'),
            new CredentialKeyring('k1', ['k1' => str_repeat('k', 32)]),
        );

        $grant = $manager->create(
            $ids->generate(),
            new AuthenticationEvidence(['password']),
            new AuthSessionPolicy(60, 300),
            ['device' => &$device],
        );

        self::assertSame('Mobile', $device);
        self::assertSame(['device' => 'Desktop'], $grant->session->metadata);
        self::assertSame($grant->session->metadata, $manager->resume($grant->credential)?->metadata);
    }

    /** @return iterable<string, array{?RotationReason}> */
    public static function activityRenewals(): iterable
    {
        yield 'activity' => [null];
        yield 'privilege change' => [RotationReason::PrivilegeChange];
        yield 'security event' => [RotationReason::SecurityEvent];
    }

    #[DataProvider('activityRenewals')]
    public function testActivityRenewalPreservesTheAbsoluteExpiryCap(
        ?RotationReason $rotationReason,
    ): void {
        self::requireSqlite();
        $clock = new FrozenClock('2030-01-01T00:00:00.900000+00:00', 'UTC');
        $manager = new DatabaseAuthSessionManager(
            SqliteDatabaseFixture::create(),
            new UuidFactory(),
            $clock,
            new CredentialKeyring('k1', ['k1' => str_repeat('k', 32)]),
        );
        $evidence = new AuthenticationEvidence(['password']);
        $grant = $manager->create(
            (new UuidFactory())->generate(),
            $evidence,
            new AuthSessionPolicy(10, 11),
        );

        $clock->freeze('2030-01-01T00:00:02.100000+00:00');
        $manager->touch($grant->session);
        $capped = $manager->resume($grant->credential);
        self::assertNotNull($capped);
        self::assertEquals($capped->absoluteExpiresAt, $capped->idleExpiresAt);

        $clock->advance('+100000 microseconds');
        $credential = $grant->credential;

        if ($rotationReason === null) {
            $manager->touch($capped);
        } else {
            $credential = $manager->rotate($capped, $evidence, $rotationReason)->credential;
        }

        $renewed = $manager->resume($credential);
        self::assertNotNull($renewed);
        self::assertEquals($capped->idleExpiresAt, $renewed->idleExpiresAt);
        self::assertEquals($clock->now(), $renewed->lastActiveAt);

        $clock->freeze('2030-01-01T00:00:11.899999+00:00');
        self::assertNotNull($manager->resume($credential));
        $clock->advance('+1 microsecond');
        self::assertNull($manager->resume($credential));
    }

    #[DataProvider('activityRenewals')]
    public function testActivityRenewalPreservesElapsedTimeoutAcrossCalendarMonths(
        ?RotationReason $rotationReason,
    ): void {
        self::requireSqlite();
        $clock = new FrozenClock('2030-01-15T00:00:00.900000+00:00', 'UTC');
        $manager = new DatabaseAuthSessionManager(
            SqliteDatabaseFixture::create(),
            new UuidFactory(),
            $clock,
            new CredentialKeyring('k1', ['k1' => str_repeat('k', 32)]),
        );
        $evidence = new AuthenticationEvidence(['password']);
        $grant = $manager->create(
            (new UuidFactory())->generate(),
            $evidence,
            new AuthSessionPolicy(31 * 86400, 90 * 86400),
        );
        $clock->freeze('2030-02-01T00:00:00.100000+00:00');
        $credential = $grant->credential;

        if ($rotationReason === null) {
            $manager->touch($grant->session);
        } else {
            $credential = $manager->rotate($grant->session, $evidence, $rotationReason)->credential;
        }

        $renewed = $manager->resume($credential);
        self::assertNotNull($renewed);
        self::assertEquals($clock->now()->modify('+31 days'), $renewed->idleExpiresAt);
        self::assertEquals($grant->session->absoluteExpiresAt, $renewed->absoluteExpiresAt);

        $clock->freeze('2030-03-04T00:00:00.099999+00:00');
        self::assertNotNull($manager->resume($credential));
        $clock->advance('+1 microsecond');
        self::assertNull($manager->resume($credential));
    }

    /** @return iterable<string, array{RotationReason, int}> */
    public static function rotationReasons(): iterable
    {
        foreach (RotationReason::cases() as $reason) {
            yield $reason->value . ' at the same time' => [$reason, 0];
            yield $reason->value . ' after a small clock regression' => [$reason, -1];
            yield $reason->value . ' before initial authentication' => [$reason, -601];
        }
    }

    #[DataProvider('rotationReasons')]
    public function testRotationPreservesActivityWhenTheClockRegresses(
        RotationReason $reason,
        int $clockOffset,
    ): void {
        self::requireSqlite();
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $manager = new DatabaseAuthSessionManager(
            SqliteDatabaseFixture::create(),
            new UuidFactory(),
            $clock,
            new CredentialKeyring('k1', ['k1' => str_repeat('k', 32)]),
        );
        $evidence = new AuthenticationEvidence(['password']);
        $policy = new AuthSessionPolicy(1800, 28800);
        $grant = $manager->create((new UuidFactory())->generate(), $evidence, $policy);
        $clock->advance('+10 minutes');
        $manager->touch($grant->session);
        $active = $manager->resume($grant->credential);
        self::assertNotNull($active);

        $clock->advance(sprintf('%+d seconds', $clockOffset));

        // The caller may still hold the snapshot from before the latest touch.
        $rotated = $manager->rotate($grant->session, $evidence, $reason, $policy);
        $resumed = $manager->resume($rotated->credential);

        self::assertNotNull($resumed);
        self::assertEquals($active->lastActiveAt, $resumed->lastActiveAt);
        self::assertEquals($active->idleExpiresAt, $resumed->idleExpiresAt);
        self::assertSame(2, $resumed->credentialGeneration);
        self::assertTrue($manager->isGrantCurrent($rotated));
        self::assertNull($manager->resume($grant->credential));

        if ($reason === RotationReason::Reauthentication) {
            self::assertEquals($active->lastActiveAt, $resumed->reauthenticatedAt);
            self::assertEquals(
                $active->lastActiveAt->modify('+28800 seconds'),
                $resumed->absoluteExpiresAt,
            );
            self::assertSame(
                $clockOffset === 0,
                (new AssuranceRequirement(['password'], maxAge: 0))
                    ->isSatisfiedBy($resumed, $clock->now()),
                'A future-dated proof must wait for the wall clock to catch up.',
            );
        } else {
            self::assertEquals($grant->session->absoluteExpiresAt, $resumed->absoluteExpiresAt);
        }

        $clock->advance(sprintf('+%d seconds', 1 - $clockOffset));
        $next = $manager->rotate($resumed, $evidence, $reason, $policy);

        self::assertSame(3, $next->session->credentialGeneration);
        self::assertEquals($clock->now(), $next->session->lastActiveAt);
        self::assertNull($manager->resume($rotated->credential));
        self::assertNotNull($manager->resume($next->credential));
    }

    public function testNumericMetadataNamesAndFloatValuesSurvivePersistenceAndRotation(): void
    {
        self::requireSqlite();
        $manager = self::manager(SqliteDatabaseFixture::create());
        $subject = (new UuidFactory())->generate();
        $evidence = new AuthenticationEvidence(['password']);
        $metadata = [
            '0' => 'zero',
            '42' => 'numeric',
            '001' => 'leading zero',
            'device' => 'Browser',
            'integralFloat' => 1.0,
            'negativeZero' => -0.0,
        ];
        $grant = $manager->create(
            $subject,
            $evidence,
            new AuthSessionPolicy(1800, 28800),
            $metadata,
        );

        self::assertSame($metadata, $grant->session->metadata);
        $resumed = $manager->resume($grant->credential);
        self::assertNotNull($resumed);
        self::assertSame($metadata, $resumed->metadata);
        $negativeZero = $resumed->metadata['negativeZero'];
        self::assertSame(-INF, fdiv(1.0, $negativeZero));
        self::assertSame($metadata, $manager->find($grant->session->uuid)?->metadata);
        self::assertSame($metadata, $manager->all($subject)[0]->metadata);

        $rotated = $manager->rotate($grant->session, $evidence, RotationReason::SecurityEvent);

        self::assertSame($metadata, $rotated->session->metadata);
        self::assertSame($metadata, $manager->resume($rotated->credential)?->metadata);
    }

    public function testExpiredReadDoesNotRevokeAConcurrentlyRenewedSession(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $keyring = new CredentialKeyring('k1', ['k1' => str_repeat('k', 32)]);
        $writer = new DatabaseAuthSessionManager($database, new UuidFactory(), $clock, $keyring);
        $grant = $writer->create(
            (new UuidFactory())->generate(),
            new AuthenticationEvidence(['password']),
            new AuthSessionPolicy(1800, 28800),
        );

        // Resume reads the original row first. Another request then renews it
        // before the reader evaluates that old snapshot at its expiry boundary.
        $readerClock = $this->createStub(ClockInterface::class);
        $readerClock->method('now')->willReturnCallback(
            static function () use ($writer, $grant, $clock): \DateTimeImmutable {
                $clock->advance('+1700 seconds');
                $writer->touch($grant->session);
                $clock->advance('+200 seconds');

                return $clock->now();
            },
        );
        $reader = new DatabaseAuthSessionManager($database, new UuidFactory(), $readerClock, $keyring);

        self::assertNull($reader->resume($grant->credential));
        $renewed = $writer->resume($grant->credential);
        self::assertNotNull($renewed);
        self::assertSame('2030-01-01T00:58:20+00:00', $renewed->idleExpiresAt->format(DATE_ATOM));

        $clock->advance('+1600 seconds');
        self::assertNull($writer->resume($grant->credential));
        self::assertFalse($writer->isGrantCurrent($grant));
    }

    public function testActivityDoesNotMoveBackwardsWhenTheClockRegresses(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $manager = new DatabaseAuthSessionManager(
            $database,
            new UuidFactory(),
            $clock,
            new CredentialKeyring('k1', ['k1' => str_repeat('k', 32)]),
        );
        $grant = $manager->create(
            (new UuidFactory())->generate(),
            new AuthenticationEvidence(['password']),
            new AuthSessionPolicy(1800, 28800),
        );

        $clock->advance('-1 second');
        $manager->touch($grant->session);
        $unchanged = $manager->resume($grant->credential);

        self::assertNotNull($unchanged);
        self::assertEquals($grant->session->lastActiveAt, $unchanged->lastActiveAt);
        self::assertEquals($grant->session->idleExpiresAt, $unchanged->idleExpiresAt);

        $clock->advance('+2 seconds');
        $manager->touch($unchanged);
        $advanced = $manager->resume($grant->credential);

        self::assertNotNull($advanced);
        self::assertEquals($clock->now(), $advanced->lastActiveAt);
        self::assertEquals($clock->now()->modify('+1800 seconds'), $advanced->idleExpiresAt);
    }

    public function testRawCredentialIsNeverPersistedAndCanResume(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $manager = self::manager($database);
        $grant = $manager->create(
            (new UuidFactory())->generate(),
            new AuthenticationEvidence(['otp.email']),
            new AuthSessionPolicy(1800, 28800),
            ['device' => 'Browser'],
        );
        $row = $database->select()
            ->from('auth_sessions')
            ->where('uuid', $grant->session->uuid->toString())
            ->run()
            ->fetch();

        self::assertIsArray($row);
        self::assertArrayNotHasKey('created_at', $row);
        $hash = $row['credential_hash'] ?? null;
        self::assertIsString($hash);
        self::assertNotSame($grant->credential->toString(), $hash);
        self::assertSame(64, strlen($hash));

        $resumed = $manager->resume($grant->credential);
        self::assertNotNull($resumed);
        self::assertTrue($resumed->uuid->equals($grant->session->uuid));
    }

    public function testRotationKeepsStableUuidAndTombstoneCanRevokeSuccessor(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $manager = self::manager($database);
        $policy = new AuthSessionPolicy(1800, 28800);
        $grant = $manager->create(
            (new UuidFactory())->generate(),
            new AuthenticationEvidence(['otp.email']),
            $policy,
        );
        $oldCredential = $grant->credential;
        $rotated = $manager->rotate(
            $grant->session,
            new AuthenticationEvidence(['webauthn'], ['user_verified']),
            RotationReason::Reauthentication,
            $policy,
        );

        self::assertTrue($rotated->session->uuid->equals($grant->session->uuid));
        self::assertSame(2, $rotated->session->credentialGeneration);
        self::assertSame(
            ['otp.email', 'webauthn'],
            $rotated->session->evidence->methods,
        );
        self::assertSame(
            ['webauthn'],
            $rotated->session->reauthenticationEvidence?->methods,
        );
        self::assertNull($manager->resume($oldCredential));
        self::assertNotNull($manager->resume($rotated->credential));

        $manager->revokePresentedCredential(
            $oldCredential,
            RevocationReason::Logout,
        );

        self::assertNull($manager->resume($rotated->credential));
    }

    public function testPresentedCredentialTombstoneRequiresItsOwnKeyIdentifier(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $keys = new CredentialKeyring('old', ['old' => str_repeat('a', 32), 'new' => str_repeat('b', 32)]);
        $manager = new DatabaseAuthSessionManager($database, new UuidFactory(), $clock, $keys);
        $proof = new AuthenticationEvidence(['password']);
        $grant = $manager->create((new UuidFactory())->generate(), $proof, new AuthSessionPolicy(1800, 28800));
        $rotatedManager = new DatabaseAuthSessionManager(
            $database,
            new UuidFactory(),
            $clock,
            new CredentialKeyring('new', ['old' => str_repeat('a', 32), 'new' => str_repeat('b', 32)]),
        );
        $successor = $rotatedManager->rotate($grant->session, $proof, RotationReason::SecurityEvent);
        $other = $rotatedManager->create($grant->session->subjectId, $proof, new AuthSessionPolicy(1800, 28800));

        $table = 'auth_session_credential_tombstones';
        $row = $database->select()->from($table)->run()->fetch();
        self::assertIsArray($row);
        self::assertSame('old', $row['credential_key_id']);
        $database->update($table)->where('credential_hash', $row['credential_hash'])
            ->values(['credential_key_id' => 'new'])->run();

        $rotatedManager->revokePresentedCredential($grant->credential, RevocationReason::Logout);
        self::assertTrue($rotatedManager->isGrantCurrent($successor));
        self::assertTrue($rotatedManager->isGrantCurrent($other));

        $database->update($table)->where('credential_hash', $row['credential_hash'])
            ->values(['credential_key_id' => 'old'])->run();
        $rotatedManager->revokePresentedCredential($grant->credential, RevocationReason::Logout);

        self::assertNull($rotatedManager->resume($successor->credential));
        self::assertTrue($rotatedManager->isGrantCurrent($other));
    }

    public function testReauthenticationResetsIdleAndOverallTimeouts(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $manager = new DatabaseAuthSessionManager(
            $database,
            new UuidFactory(),
            $clock,
            new CredentialKeyring(
                'k1',
                ['k1' => str_repeat('k', 32)],
            ),
        );
        $policy = new AuthSessionPolicy(1800, 28800);
        $grant = $manager->create(
            (new UuidFactory())->generate(),
            new AuthenticationEvidence(['password'], ['knowledge']),
            $policy,
        );

        $clock->advance('+10 minutes');

        $rotated = $manager->rotate(
            $grant->session,
            new AuthenticationEvidence(
                ['webauthn'],
                ['phishing_resistant', 'user_verified'],
            ),
            RotationReason::Reauthentication,
            $policy,
        );

        self::assertSame(
            '2030-01-01T00:40:00+00:00',
            $rotated->session->idleExpiresAt->format(DATE_ATOM),
        );
        self::assertSame(
            '2030-01-01T08:10:00+00:00',
            $rotated->session->absoluteExpiresAt->format(DATE_ATOM),
        );

        $clock->advance('+10 minutes');

        $rotatedAgain = $manager->rotate(
            $rotated->session,
            new AuthenticationEvidence(['totp'], ['possession']),
            RotationReason::Reauthentication,
            $policy,
        );

        self::assertSame(
            '2030-01-01T08:20:00+00:00',
            $rotatedAgain->session->absoluteExpiresAt->format(DATE_ATOM),
        );

        $resumed = $manager->resume($rotatedAgain->credential);
        $registered = $manager->find($grant->session->uuid);
        $listed = $manager->all($grant->session->subjectId);

        self::assertNotNull($resumed);
        self::assertNotNull($registered);
        self::assertCount(1, $listed);

        foreach ([$grant->session, $rotated->session, $rotatedAgain->session, $resumed, $registered, $listed[0]] as $session) {
            self::assertSame(
                '2030-01-01T00:00:00+00:00',
                $session->authenticatedAt->format(DATE_ATOM),
            );
        }

        foreach ([$rotatedAgain->session, $resumed, $registered, $listed[0]] as $session) {
            self::assertSame(
                '2030-01-01T00:20:00+00:00',
                $session->reauthenticatedAt?->format(DATE_ATOM),
            );
            self::assertSame(['totp'], $session->reauthenticationEvidence?->methods);
        }
    }

    public function testBulkRevocationPersistsExplicitReason(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $manager = self::manager($database);
        $subject = (new UuidFactory())->generate();

        $manager->create(
            $subject,
            new AuthenticationEvidence(['session']),
            new AuthSessionPolicy(1800, 28800),
        );
        $manager->create(
            $subject,
            new AuthenticationEvidence(['session']),
            new AuthSessionPolicy(1800, 28800),
        );

        $manager->revokeAll(
            $subject,
            reason: RevocationReason::AccountDisabled,
        );

        $rows = $database->select('revocation_reason')
            ->from('auth_sessions')
            ->where('subject_uuid', $subject->toString())
            ->run()
            ->fetchAll();

        self::assertCount(2, $rows);
        foreach ($rows as $row) {
            self::assertIsArray($row);
            self::assertSame(
                RevocationReason::AccountDisabled->value,
                $row['revocation_reason'] ?? null,
            );
        }
    }

    public function testRegistryUsesPublicUuidWithoutExposingCredential(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $manager = self::manager($database);
        $subject = (new UuidFactory())->generate();
        $grant = $manager->create(
            $subject,
            new AuthenticationEvidence(['session']),
            new AuthSessionPolicy(1800, 28800),
        );

        $sessions = $manager->all($subject);

        self::assertCount(1, $sessions);
        self::assertTrue($sessions[0]->uuid->equals($grant->session->uuid));
        self::assertObjectNotHasProperty('credential', $sessions[0]);
    }

    public function testRegistryOmitsSessionsThatExpireDuringTheRead(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $ids = new UuidFactory();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $manager = new DatabaseAuthSessionManager(
            $database, $ids, $clock, new CredentialKeyring('k1', ['k1' => str_repeat('k', 32)]),
        );
        $subject = $ids->generate();
        $evidence = new AuthenticationEvidence(['password']);
        $manager->create($subject, $evidence, new AuthSessionPolicy(1, 300));
        $live = $manager->create($subject, $evidence, new AuthSessionPolicy(2, 300));
        $driver = $database->getDriver(DatabaseInterface::WRITE);
        self::assertInstanceOf(LoggerAwareInterface::class, $driver);
        $driver->setLogger(new class($clock) extends AbstractLogger {
            public function __construct(private FrozenClock $clock) {}

            public function log($level, string|\Stringable $message, array $context = []): void
            {
                if (str_starts_with((string) $message, 'SELECT')) {
                    $this->clock->freeze('2030-01-01T00:00:01Z');
                }
            }
        });

        $active = $manager->all($subject);

        self::assertCount(1, $active);
        self::assertTrue($active[0]->uuid->equals($live->session->uuid));
    }

    public function testRotationRejectsMismatchedSubjectWithoutChangingStoredSession(): void
    {
        self::requireSqlite();
        $manager = self::manager(SqliteDatabaseFixture::create());
        $evidence = new AuthenticationEvidence(['password']);
        $grant = $manager->create(
            (new UuidFactory())->generate(),
            $evidence,
            new AuthSessionPolicy(1800, 28800),
        );
        $session = $grant->session;
        $foreign = new AuthSession(
            $session->uuid,
            (new UuidFactory())->generate(),
            $session->evidence,
            $session->credentialGeneration,
            $session->authenticatedAt,
            $session->reauthenticatedAt,
            $session->lastActiveAt,
            $session->idleExpiresAt,
            $session->absoluteExpiresAt,
        );

        self::assertFalse($manager->isGrantCurrent(new AuthSessionGrant($foreign, $grant->credential)));

        try {
            $manager->rotate($foreign, $evidence, RotationReason::SecurityEvent);
            self::fail('A session belonging to a different subject was rotated.');
        } catch (\InvalidArgumentException $exception) {
            self::assertSame('Authentication session subject does not match the stored session.', $exception->getMessage());
        }

        $current = $manager->resume($grant->credential);
        self::assertNotNull($current);
        self::assertTrue($current->subjectId->equals($session->subjectId));
        self::assertSame($session->credentialGeneration, $current->credentialGeneration);
    }

    public function testGrantCompensationRevokesOnlyTheMatchingCredentialGeneration(): void
    {
        self::requireSqlite();
        $manager = self::manager(SqliteDatabaseFixture::create());
        $evidence = new AuthenticationEvidence(['password']);
        $grant = $manager->create(
            (new UuidFactory())->generate(),
            $evidence,
            new AuthSessionPolicy(1800, 28800),
        );
        $successor = $manager->rotate($grant->session, $evidence, RotationReason::SecurityEvent);

        $manager->revokeGrant($grant, RevocationReason::SecurityEvent);
        self::assertNotNull($manager->resume($successor->credential));
        self::assertTrue($manager->isGrantCurrent($successor));

        $manager->revokeGrant(
            new AuthSessionGrant($successor->session, $grant->credential),
            RevocationReason::SecurityEvent,
        );
        self::assertTrue($manager->isGrantCurrent($successor));

        $manager->revokeGrant($successor, RevocationReason::SecurityEvent);
        self::assertNull($manager->resume($successor->credential));
        self::assertFalse($manager->isGrantCurrent($successor));
        $manager->revokeGrant($successor, RevocationReason::SecurityEvent);
        self::assertFalse($manager->isGrantCurrent($successor));
    }

    public function testGrantCompensationChecksTheKeyIdentifierTogetherWithItsHash(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $keys = new CredentialKeyring('old', ['old' => str_repeat('a', 32), 'new' => str_repeat('b', 32)]);
        $manager = new DatabaseAuthSessionManager($database, new UuidFactory(), $clock, $keys);
        $grant = $manager->create(
            (new UuidFactory())->generate(),
            new AuthenticationEvidence(['password']),
            new AuthSessionPolicy(1800, 28800),
        );

        // Simulate inconsistent persisted key metadata. The old hash is still
        // among the candidates, but does not match the declared key.
        $database->update('auth_sessions')->where('uuid', $grant->session->uuid->toString())
            ->values(['credential_key_id' => 'new'])->run();
        self::assertFalse($manager->isGrantCurrent($grant));
        $manager->revokeGrant($grant, RevocationReason::SecurityEvent);
        $row = $database->select()->from('auth_sessions')->run()->fetch();
        self::assertIsArray($row);
        self::assertNull($row['revoked_at']);

        $database->update('auth_sessions')->where('uuid', $grant->session->uuid->toString())
            ->values(['credential_key_id' => 'old'])->run();
        self::assertTrue($manager->isGrantCurrent($grant));
        $manager->revokeGrant($grant, RevocationReason::SecurityEvent);
        self::assertNull($manager->resume($grant->credential));
        $row = $database->select()->from('auth_sessions')->run()->fetch();
        self::assertIsArray($row);
        self::assertSame('security_event', $row['revocation_reason']);
    }

    public function testGrantCompensationStillRevokesTheExactGrantWhenTheClockFails(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $keys = new CredentialKeyring('test', ['test' => str_repeat('k', 32)]);
        $writer = new DatabaseAuthSessionManager($database, new UuidFactory(), $clock, $keys);
        $subject = (new UuidFactory())->generate();
        $proof = new AuthenticationEvidence(['password']);
        $policy = new AuthSessionPolicy(1800, 28800);
        $old = $writer->create($subject, $proof, $policy);
        $successor = $writer->rotate($old->session, $proof, RotationReason::SecurityEvent);
        $other = $writer->create($subject, $proof, $policy);
        $failedClock = $this->createStub(ClockInterface::class);
        $failedClock->method('now')->willThrowException(new \RuntimeException('Synthetic clock outage.'));
        $compensator = new DatabaseAuthSessionManager($database, new UuidFactory(), $failedClock, $keys);

        $compensator->revokeGrant($old, RevocationReason::SecurityEvent);
        self::assertTrue($writer->isGrantCurrent($successor));
        $compensator->revokeGrant($successor, RevocationReason::SecurityEvent);
        self::assertNull($writer->resume($successor->credential));
        self::assertTrue($writer->isGrantCurrent($other));
        $row = $database->select()->from('auth_sessions')->where('uuid', $successor->session->uuid->toString())->run()->fetch();
        self::assertIsArray($row);
        self::assertSame('security_event', $row['revocation_reason']);
        self::assertSame($successor->session->lastActiveAt->format('Y-m-d H:i:s.u'), $row['revoked_at']);
    }

    public function testTouchCannotRenewUsingForgedSnapshotDeadlinesOrSubject(): void
    {
        self::requireSqlite();
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $manager = new DatabaseAuthSessionManager(
            SqliteDatabaseFixture::create(),
            new UuidFactory(),
            $clock,
            new CredentialKeyring('k1', ['k1' => str_repeat('k', 32)]),
        );
        $grant = $manager->create(
            (new UuidFactory())->generate(),
            new AuthenticationEvidence(['password']),
            new AuthSessionPolicy(30, 300),
        );
        $session = $grant->session;
        $clock->advance('+10 seconds');

        foreach (['subject', 'idle', 'absolute'] as $field) {
            $foreign = new AuthSession(
                $session->uuid,
                $field === 'subject' ? (new UuidFactory())->generate() : $session->subjectId,
                $session->evidence,
                $session->credentialGeneration,
                $session->authenticatedAt,
                $session->reauthenticatedAt,
                $session->lastActiveAt,
                $field === 'idle' ? $session->idleExpiresAt->modify('+60 seconds') : $session->idleExpiresAt,
                $field === 'absolute' ? $session->absoluteExpiresAt->modify('+60 seconds') : $session->absoluteExpiresAt,
            );
            $manager->touch($foreign);
            $stored = $manager->resume($grant->credential);
            self::assertNotNull($stored);
            self::assertEquals($session->lastActiveAt, $stored->lastActiveAt);
            self::assertEquals($session->idleExpiresAt, $stored->idleExpiresAt);
            self::assertEquals($session->absoluteExpiresAt, $stored->absoluteExpiresAt);
        }

        $manager->touch($session);
        $renewed = $manager->resume($grant->credential);
        self::assertNotNull($renewed);
        self::assertEquals($clock->now(), $renewed->lastActiveAt);
        self::assertEquals($clock->now()->modify('+30 seconds'), $renewed->idleExpiresAt);
    }

    public function testInvalidStoredSessionExpiryIsNotNormalizedIntoAnActiveGrant(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $manager = self::manager($database);
        $grant = $manager->create(
            (new UuidFactory())->generate(),
            new AuthenticationEvidence(['password']),
            new AuthSessionPolicy(1800, 28800),
        );

        foreach (['2030-01-01 00:60:00', '2030-01-01 00:00:60.000000'] as $expiry) {
            $database->update('auth_sessions')
                ->where('uuid', $grant->session->uuid->toString())
                ->values(['idle_expires_at' => $expiry])->run();
            foreach ([
                fn() => $manager->isGrantCurrent($grant),
                fn() => $manager->resume($grant->credential),
            ] as $operation) {
                try {
                    $operation();
                    self::fail('Invalid stored session expiry was accepted.');
                } catch (\UnexpectedValueException $exception) {
                    self::assertSame('Authentication-session timestamp is invalid.', $exception->getMessage());
                }
            }
            self::assertSame(1, $database->select()->from('auth_sessions')->where('revoked_at', null)->count());
        }

        $database->update('auth_sessions')->where('uuid', $grant->session->uuid->toString())
            ->values(['idle_expires_at' => '2030-01-01 00:30:00.1'])->run();
        self::assertTrue($manager->isGrantCurrent($grant));
        $resumed = $manager->resume($grant->credential);
        self::assertNotNull($resumed);
        self::assertSame('2030-01-01 00:30:00.100000', $resumed->idleExpiresAt->format('Y-m-d H:i:s.u'));
    }

    public function testResumeReadsLegacyEvidenceAndDistinguishesSqlNullFromJsonNull(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $manager = self::manager($database);
        $grant = $manager->create(
            (new UuidFactory())->generate(),
            new AuthenticationEvidence(['password']),
            new AuthSessionPolicy(1800, 28800),
        );

        $database->update('auth_sessions')
            ->where('uuid', $grant->session->uuid->toString())
            ->values(['evidence' => '{"methods":["otp.email"],"capabilities":{"2":"possession"}}'])
            ->run();
        $resumed = $manager->resume($grant->credential);
        self::assertNotNull($resumed);
        self::assertSame(['otp.email'], $resumed->evidence->methods);
        self::assertSame(['possession'], $resumed->evidence->capabilities);
        self::assertNull($resumed->reauthenticationEvidence);

        $database->update('auth_sessions')
            ->where('uuid', $grant->session->uuid->toString())
            ->values(['reauthentication_evidence' => 'null'])
            ->run();

        $this->expectException(\UnexpectedValueException::class);
        $this->expectExceptionMessage('Persisted authentication evidence is invalid.');
        $manager->resume($grant->credential);
    }

    public function testMalformedNullableReauthenticationTimestampHasItsOwnError(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $manager = self::manager($database);
        $grant = $manager->create(
            (new UuidFactory())->generate(),
            new AuthenticationEvidence(['password']),
            new AuthSessionPolicy(1800, 28800),
        );

        $stored = $manager->resume($grant->credential);
        self::assertNotNull($stored);
        self::assertNull($stored->reauthenticatedAt);

        $database->update('auth_sessions')
            ->where('uuid', $grant->session->uuid->toString())
            ->values(['reauthenticated_at' => '2030-02-29 00:00:00'])
            ->run();

        try {
            $manager->resume($grant->credential);
            self::fail('Invalid nullable timestamp was accepted.');
        } catch (\UnexpectedValueException $error) {
            self::assertSame('Authentication-session nullable timestamp is invalid.', $error->getMessage());
        }
    }

    private static function manager(
        \Cycle\Database\DatabaseInterface $database,
    ): DatabaseAuthSessionManager {
        return new DatabaseAuthSessionManager(
            $database,
            new UuidFactory(),
            new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC'),
            new CredentialKeyring('k1', ['k1' => str_repeat('k', 32)]),
        );
    }

    private static function requireSqlite(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
    }
}
