<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Database;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Session\AuthSession;
use Componenta\Auth\Session\AuthSessionGrant;
use Componenta\Auth\Session\AuthSessionManagerInterface;
use Componenta\Auth\Session\AuthSessionPolicy;
use Componenta\Auth\Session\AuthSessionRegistryInterface;
use Componenta\Auth\Session\ConcurrentSessionOverflow;
use Componenta\Auth\Session\Database\Exception\IssuanceCompensationException;
use Componenta\Auth\Session\Exception\ConcurrentSessionLimitExceeded;
use Componenta\Auth\Session\Exception\ConcurrentSessionRotationException;
use Componenta\Auth\Session\RevocationReason;
use Componenta\Auth\Session\RotationReason;
use Componenta\Auth\Session\SessionCredential;
use Componenta\Identity\Uuid;
use Componenta\Identity\UuidFactoryInterface;
use Componenta\Identity\UuidInterface;
use Cycle\Database\DatabaseInterface;
use Cycle\Database\Injection\Fragment;
use Cycle\Database\Query\OnConflict;
use Cycle\Database\Query\UpdateQuery;
use DateInterval;
use DateTimeImmutable;
use DateTimeZone;
use Psr\Clock\ClockInterface;

/** Security-state reads must use the writer: replicas may still accept revoked credentials. */
final readonly class DatabaseAuthSessionManager implements
    AuthSessionManagerInterface,
    AuthSessionRegistryInterface
{
    public function __construct(
        private DatabaseInterface $database,
        private UuidFactoryInterface $uuids,
        private ClockInterface $clock,
        private CredentialKeyring $keyring,
        private DatabaseAuthSessionConfig $config = new DatabaseAuthSessionConfig(),
    ) {}

    #[\Override]
    public function create(
        UuidInterface $subjectId,
        AuthenticationEvidence $evidence,
        AuthSessionPolicy $policy,
        array $metadata = [],
    ): AuthSessionGrant {
        $grant = $this->database->transaction(function () use (
            $subjectId,
            $evidence,
            $policy,
            $metadata,
        ): AuthSessionGrant {
            $this->acquireSubjectLock($subjectId);
            $now = $this->now();
            $active = $policy->maximumConcurrentSessions === null
                ? []
                : $this->activeRows($subjectId, $now);

            if (
                $policy->maximumConcurrentSessions !== null
                && count($active) >= $policy->maximumConcurrentSessions
            ) {
                if ($policy->overflow === ConcurrentSessionOverflow::RejectNew) {
                    throw new ConcurrentSessionLimitExceeded(
                        'Maximum concurrent authentication sessions reached.',
                    );
                }

                $revoke = count($active) - $policy->maximumConcurrentSessions + 1;

                foreach (array_slice($active, 0, $revoke) as $row) {
                    $this->revokeUuid(
                        self::stringValue($row, 'uuid'),
                        RevocationReason::Superseded,
                        $now,
                    );
                }
            }

            $uuid = $this->uuids->generate();
            $credential = SessionCredential::generate();
            $keyId = $this->keyring->currentKeyId;
            $credentialHash = $this->keyring->hash($credential);
            $absoluteExpiresAt = $now->modify(
                sprintf('+%d seconds', $policy->absoluteTimeout),
            );
            $idleExpiresAt = $now->modify(
                sprintf('+%d seconds', $policy->idleTimeout),
            );

            if ($idleExpiresAt > $absoluteExpiresAt) {
                $idleExpiresAt = $absoluteExpiresAt;
            }

            $this->database->insert($this->config->sessionTable)->values([
                'uuid' => $uuid->toString(),
                'subject_uuid' => $subjectId->toString(),
                'credential_hash' => $credentialHash,
                'credential_key_id' => $keyId,
                'credential_generation' => 1,
                'authenticated_at' => $this->format($now),
                'reauthenticated_at' => null,
                'last_active_at' => $this->format($now),
                'idle_expires_at' => $this->format($idleExpiresAt),
                'absolute_expires_at' => $this->format($absoluteExpiresAt),
                'evidence' => self::encodeEvidence($evidence),
                'reauthentication_evidence' => null,
                'metadata' => self::encodeMetadata($metadata),
                'revoked_at' => null,
                'revocation_reason' => null,
            ])->run();

            // If issuance has already expired, roll back the insert AND any
            // previous sessions evicted by the concurrency policy.
            if ($idleExpiresAt <= $this->now()) {
                throw new \RuntimeException('Authentication session expired before issuance completed.');
            }

            return new AuthSessionGrant(
                new AuthSession(
                    $uuid,
                    $subjectId,
                    $evidence,
                    1,
                    $now,
                    null,
                    $now,
                    $idleExpiresAt,
                    $absoluteExpiresAt,
                    $metadata,
                ),
                $credential,
            );
        });

        // Commit acknowledgement can also arrive after the new deadline.
        // Once committed, never restore sessions evicted by this transaction:
        // another operation may have observed or changed that state.
        try {
            $completedAt = $this->now();
        } catch (\Throwable $exception) {
            try {
                $this->revokeGrantAt($grant, RevocationReason::SecurityEvent, $grant->session->authenticatedAt);
            } catch (\Throwable $cleanupFailure) {
                throw new IssuanceCompensationException($exception, $cleanupFailure);
            }

            throw $exception;
        }

        if ($grant->session->idleExpiresAt <= $completedAt) {
            $this->revokeGrantAt($grant, RevocationReason::Expired, $completedAt);
            throw new \RuntimeException('Authentication session expired before issuance completed.');
        }

        return $grant;
    }

    #[\Override]
    public function resume(
        #[\SensitiveParameter]
        SessionCredential $credential,
    ): ?AuthSession {
        $row = $this->findByCredential($credential);

        if ($row === null) {
            return null;
        }

        $now = $this->now();

        if (!$this->isActiveRow($row, $now)) {
            $formattedNow = $this->format($now);
            $this->database->update($this->config->sessionTable)
                ->where('uuid', self::stringValue($row, 'uuid'))
                ->where('revoked_at', null)
                // A touch or rotation may have renewed the selected snapshot.
                ->where(static function (UpdateQuery $query) use ($formattedNow): void {
                    $query->where('idle_expires_at', '<=', $formattedNow)
                        ->orWhere('absolute_expires_at', '<=', $formattedNow);
                })
                ->values([
                    'revoked_at' => $formattedNow,
                    'revocation_reason' => RevocationReason::Expired->value,
                ])
                ->run();

            return null;
        }

        return $this->hydrate($row);
    }

    #[\Override]
    public function touch(AuthSession $observed): void
    {
        $now = $this->now();

        if (
            $now <= $observed->lastActiveAt
            || $observed->idleExpiresAt <= $now
            || $observed->absoluteExpiresAt <= $now
        ) {
            return;
        }

        $idleExpiresAt = $now->add(
            self::idleWindow($observed->lastActiveAt, $observed->idleExpiresAt),
        );

        if ($idleExpiresAt > $observed->absoluteExpiresAt) {
            $idleExpiresAt = $observed->absoluteExpiresAt;
        }

        $this->database->begin();
        $committed = false;

        try {
            $affected = $this->database->update($this->config->sessionTable)
                ->where('uuid', $observed->uuid->toString())
                ->where('subject_uuid', $observed->subjectId->toString())
                ->where('credential_generation', $observed->credentialGeneration)
                ->where('last_active_at', $this->format($observed->lastActiveAt))
                ->where('idle_expires_at', $this->format($observed->idleExpiresAt))
                ->where('absolute_expires_at', $this->format($observed->absoluteExpiresAt))
                ->where('revoked_at', null)
                ->where('idle_expires_at', '>', $this->format($now))
                ->where('absolute_expires_at', '>', $this->format($now))
                ->values([
                    'last_active_at' => $this->format($now),
                    'idle_expires_at' => $this->format($idleExpiresAt),
                ])
                ->run();

            if ($affected === 1) {
                $completedAt = $this->now();

                // A conditional write may wait after its timestamp was bound.
                // Roll back this renewal before it can revive an expired row.
                if (
                    $observed->idleExpiresAt <= $completedAt
                    || $observed->absoluteExpiresAt <= $completedAt
                ) {
                    return;
                }
            }

            $this->database->commit();
            $committed = true;
        } finally {
            if (!$committed) {
                $this->database->rollback();
            }
        }
    }

    #[\Override]
    public function rotate(
        AuthSession $observed,
        AuthenticationEvidence $evidence,
        RotationReason $reason,
        ?AuthSessionPolicy $policy = null,
    ): AuthSessionGrant {
        return $this->database->transaction(function () use (
            $observed,
            $evidence,
            $reason,
            $policy,
        ): AuthSessionGrant {
            $row = $this->rowByUuid($observed->uuid);

            if ($row === null || !$this->isActiveRow($row, $this->now())) {
                throw new \InvalidArgumentException(
                    'Authentication session is unavailable.',
                );
            }

            $subjectId = Uuid::fromString(self::stringValue($row, 'subject_uuid'));
            if (!$subjectId->equals($observed->subjectId)) {
                throw new \InvalidArgumentException(
                    'Authentication session subject does not match the stored session.',
                );
            }

            $generation = self::intValue($row, 'credential_generation');

            if ($generation !== $observed->credentialGeneration) {
                throw new ConcurrentSessionRotationException(
                    'Authentication session generation changed concurrently.',
                );
            }

            $now = $this->now();
            $lastActiveAt = $this->date(
                self::stringValue($row, 'last_active_at'),
            );

            if ($now < $lastActiveAt) {
                // Preserve the persisted timeline across clock skew. Freshness
                // checks reject a proof in the future until wall time catches up.
                $now = $lastActiveAt;
            }

            $oldHash = self::stringValue($row, 'credential_hash');
            $oldKeyId = self::stringValue($row, 'credential_key_id');

            $this->database->insert($this->config->tombstoneTable)->values([
                'credential_hash' => $oldHash,
                'credential_key_id' => $oldKeyId,
                'session_uuid' => $observed->uuid->toString(),
                'replaced_generation' => $generation,
                'expires_at' => $this->format(
                    $now->modify(sprintf('+%d seconds', $this->config->tombstoneTtl)),
                ),
            ])->onConflict(
                OnConflict::target('credential_hash')->doNothing(),
            )->run();

            $credential = SessionCredential::generate();
            $keyId = $this->keyring->currentKeyId;
            $newHash = $this->keyring->hash($credential);
            $absoluteExpiresAt = $this->date(
                self::stringValue($row, 'absolute_expires_at'),
            );

            if ($reason === RotationReason::Reauthentication) {
                if ($policy === null) {
                    throw new \InvalidArgumentException(
                        'Reauthentication rotation requires an authentication-session policy.',
                    );
                }

                $idleWindow = new DateInterval(sprintf('PT%dS', $policy->idleTimeout));
                $absoluteExpiresAt = $now->modify(
                    sprintf('+%d seconds', $policy->absoluteTimeout),
                );
            } else {
                $idleWindow = $policy !== null
                    ? new DateInterval(sprintf('PT%dS', $policy->idleTimeout))
                    : self::idleWindow(
                        $lastActiveAt,
                        $this->date(
                            self::stringValue($row, 'idle_expires_at'),
                        ),
                    );

                if ($policy !== null) {
                    $policyAbsolute = $now->modify(
                        sprintf('+%d seconds', $policy->absoluteTimeout),
                    );

                    if ($policyAbsolute < $absoluteExpiresAt) {
                        $absoluteExpiresAt = $policyAbsolute;
                    }
                }
            }

            $idleExpiresAt = $now->add($idleWindow);

            if ($idleExpiresAt > $absoluteExpiresAt) {
                $idleExpiresAt = $absoluteExpiresAt;
            }

            $currentEvidence = self::decodeEvidence(
                self::stringValue($row, 'evidence'),
            );

            if ($reason === RotationReason::Reauthentication) {
                $reauthenticatedAt = $now;
                $reauthenticationEvidence = $evidence;
                $effectiveEvidence = $currentEvidence->merge($evidence);
            } else {
                $reauthenticatedAt = self::nullableDate(
                    $row['reauthenticated_at'] ?? null,
                );
                $reauthenticationEvidence = self::decodeNullableEvidence(
                    $row['reauthentication_evidence'] ?? null,
                );
                $effectiveEvidence = $evidence;
            }

            $affected = $this->database->update($this->config->sessionTable)
                ->where('uuid', $observed->uuid->toString())
                ->where('credential_generation', $generation)
                ->where('subject_uuid', $subjectId->toString())
                ->where('credential_hash', $oldHash)
                // A concurrent touch must not be overwritten using a stale idle window.
                ->where('last_active_at', self::stringValue($row, 'last_active_at'))
                ->where('idle_expires_at', self::stringValue($row, 'idle_expires_at'))
                ->where('absolute_expires_at', self::stringValue($row, 'absolute_expires_at'))
                ->where('revoked_at', null)
                ->values([
                    'credential_hash' => $newHash,
                    'credential_key_id' => $keyId,
                    'credential_generation' => $generation + 1,
                    'evidence' => self::encodeEvidence($effectiveEvidence),
                    'reauthentication_evidence' =>
                        $reauthenticationEvidence === null
                            ? null
                            : self::encodeEvidence(
                                $reauthenticationEvidence,
                            ),
                    'reauthenticated_at' => $reauthenticatedAt === null
                        ? null
                        : $this->format($reauthenticatedAt),
                    'last_active_at' => $this->format($now),
                    'idle_expires_at' => $this->format($idleExpiresAt),
                    'absolute_expires_at' => $this->format($absoluteExpiresAt),
                ])
                ->run();

            if ($affected !== 1) {
                throw new ConcurrentSessionRotationException(
                    'Authentication session state changed concurrently.',
                );
            }

            // The write may wait after the original deadlines were checked.
            // Reject before commit so both the rotation and tombstone roll back.
            if (!$this->isActiveRow($row, $this->now())) {
                throw new \InvalidArgumentException(
                    'Authentication session is unavailable.',
                );
            }

            return new AuthSessionGrant(
                new AuthSession(
                    $observed->uuid,
                    $subjectId,
                    $effectiveEvidence,
                    $generation + 1,
                    $this->date(self::stringValue($row, 'authenticated_at')),
                    $reauthenticatedAt,
                    $now,
                    $idleExpiresAt,
                    $absoluteExpiresAt,
                    self::decodeMetadata(self::stringValue($row, 'metadata')),
                    reauthenticationEvidence: $reauthenticationEvidence,
                ),
                $credential,
            );
        });
    }

    #[\Override]
    public function revoke(
        UuidInterface $sessionId,
        RevocationReason $reason,
    ): void {
        $this->revokeUuid($sessionId->toString(), $reason, $this->now());
    }

    #[\Override]
    public function revokeGrant(
        #[\SensitiveParameter] AuthSessionGrant $grant,
        RevocationReason $reason,
    ): void {
        try {
            $now = max($grant->session->lastActiveAt, $this->now());
        } catch (\Throwable) {
            // Compensation must still reach storage if its injected clock
            // fails. The stored grant supplies a known timestamp.
            $now = $grant->session->lastActiveAt;
        }

        $this->revokeGrantAt($grant, $reason, $now);
    }

    private function revokeGrantAt(
        #[\SensitiveParameter] AuthSessionGrant $grant,
        RevocationReason $reason,
        DateTimeImmutable $now,
    ): void {
        $candidates = $this->keyring->candidates($grant->credential);

        $this->database->update($this->config->sessionTable)
            ->where('uuid', $grant->session->uuid->toString())
            ->where('subject_uuid', $grant->session->subjectId->toString())
            ->where('credential_generation', $grant->session->credentialGeneration)
            ->where(static function (UpdateQuery $query) use ($candidates): void {
                $first = true;
                foreach ($candidates as $keyId => $hash) {
                    $pair = static function (UpdateQuery $pair) use ($keyId, $hash): void {
                        $pair->where('credential_key_id', (string) $keyId)
                            ->where('credential_hash', $hash);
                    };
                    if ($first) {
                        $query->where($pair);
                        $first = false;
                    } else {
                        $query->orWhere($pair);
                    }
                }
            })
            ->where('revoked_at', null)
            ->values([
                'revoked_at' => $this->format($now),
                'revocation_reason' => $reason->value,
            ])
            ->run();
    }

    #[\Override]
    public function revokePresentedCredential(
        #[\SensitiveParameter]
        SessionCredential $credential,
        RevocationReason $reason,
    ): void {
        $row = $this->findByCredential($credential);

        if ($row !== null) {
            $this->revokeUuid(
                self::stringValue($row, 'uuid'),
                $reason,
                $this->now(),
            );

            return;
        }

        $candidates = $this->keyring->candidates($credential);
        $row = $this->database->select(['session_uuid', 'expires_at', 'credential_key_id', 'credential_hash'])->withDriver(
            $this->database->getDriver(DatabaseInterface::WRITE),
            $this->database->getPrefix(),
        )
            ->from($this->config->tombstoneTable)
            ->where('credential_hash', 'IN', array_values($candidates))
            ->run()
            ->fetch();

        if (!is_array($row)) {
            return;
        }

        $keyId = self::stringValue($row, 'credential_key_id');
        $candidate = $candidates[$keyId] ?? null;
        if (!is_string($candidate) || !hash_equals(self::stringValue($row, 'credential_hash'), $candidate)) {
            return;
        }

        $now = $this->now();
        if ($this->date(self::stringValue($row, 'expires_at')) > $now) {
            $this->revokeUuid(
                self::stringValue($row, 'session_uuid'),
                $reason,
                $now,
            );
        }
    }

    #[\Override]
    public function revokeAll(
        UuidInterface $subjectId,
        ?UuidInterface $exceptSessionId = null,
        RevocationReason $reason = RevocationReason::UserRequested,
    ): void {
        $this->database->transaction(function () use (
            $subjectId,
            $exceptSessionId,
            $reason,
        ): void {
            $this->acquireSubjectLock($subjectId);
            $query = $this->database->update($this->config->sessionTable)
                ->where('subject_uuid', $subjectId->toString())
                ->where('revoked_at', null);

            if ($exceptSessionId !== null) {
                $query->where('uuid', '!=', $exceptSessionId->toString());
            }

            $now = $this->now();

            $query->values([
                'revoked_at' => $this->format($now),
                'revocation_reason' => $reason->value,
            ])->run();
        });
    }

    #[\Override]
    public function isGrantCurrent(AuthSessionGrant $grant): bool
    {
        $row = $this->rowByUuid($grant->session->uuid);

        if (
            $row === null
            || !$this->isActiveRow($row, $this->now())
            || !Uuid::fromString(self::stringValue($row, 'subject_uuid'))->equals($grant->session->subjectId)
            || self::intValue($row, 'credential_generation')
                !== $grant->session->credentialGeneration
        ) {
            return false;
        }

        $keyId = self::stringValue($row, 'credential_key_id');

        try {
            $expected = $this->keyring->hash($grant->credential, $keyId);
        } catch (\InvalidArgumentException) {
            return false;
        }

        return hash_equals(
            self::stringValue($row, 'credential_hash'),
            $expected,
        );
    }

    #[\Override]
    public function find(UuidInterface $sessionId): ?AuthSession
    {
        $row = $this->rowByUuid($sessionId);

        return $row !== null && $this->isActiveRow($row, $this->now())
            ? $this->hydrate($row)
            : null;
    }

    #[\Override]
    public function all(UuidInterface $subjectId): array
    {
        $rows = $this->activeRows($subjectId, $this->now());

        return array_map(
            fn(array $row): AuthSession => $this->hydrate($row),
            $rows,
        );
    }

    private function acquireSubjectLock(UuidInterface $subjectId): void
    {
        $subject = $subjectId->toString();

        $this->database->insert($this->config->subjectLockTable)->values([
            'subject_uuid' => $subject,
            'lock_version' => 0,
        ])->onConflict(
            OnConflict::target('subject_uuid')->doNothing(),
        )->run();

        $affected = $this->database->update($this->config->subjectLockTable)
            ->where('subject_uuid', $subject)
            ->values(['lock_version' => new Fragment('lock_version + 1')])
            ->run();

        if ($affected !== 1) {
            throw new \RuntimeException(
                'Could not acquire authentication-session subject lock.',
            );
        }
    }

    /** @return list<array<array-key, mixed>> */
    private function activeRows(
        UuidInterface $subjectId,
        DateTimeImmutable $now,
    ): array {
        $rows = $this->database->select()->withDriver(
            $this->database->getDriver(DatabaseInterface::WRITE),
            $this->database->getPrefix(),
        )
            ->from($this->config->sessionTable)
            ->where('subject_uuid', $subjectId->toString())
            ->where('revoked_at', null)
            ->where('idle_expires_at', '>', $this->format($now))
            ->where('absolute_expires_at', '>', $this->format($now))
            ->orderBy('authenticated_at', 'ASC')
            ->run()
            ->fetchAll();

        return array_values(array_filter($rows, 'is_array'));
    }

    /** @return array<array-key, mixed>|null */
    private function rowByUuid(UuidInterface $uuid): ?array
    {
        $row = $this->database->select()->withDriver(
            $this->database->getDriver(DatabaseInterface::WRITE),
            $this->database->getPrefix(),
        )
            ->from($this->config->sessionTable)
            ->where('uuid', $uuid->toString())
            ->run()
            ->fetch();

        return is_array($row) ? $row : null;
    }

    /** @return array<array-key, mixed>|null */
    private function findByCredential(
        #[\SensitiveParameter]
        SessionCredential $credential,
    ): ?array {
        $candidates = $this->keyring->candidates($credential);
        $row = $this->database->select()->withDriver(
            $this->database->getDriver(DatabaseInterface::WRITE),
            $this->database->getPrefix(),
        )
            ->from($this->config->sessionTable)
            ->where('credential_hash', 'IN', array_values($candidates))
            ->where('revoked_at', null)
            ->run()
            ->fetch();

        if (!is_array($row)) {
            return null;
        }

        $keyId = self::stringValue($row, 'credential_key_id');
        $candidate = $candidates[$keyId] ?? null;

        return is_string($candidate)
            && hash_equals(self::stringValue($row, 'credential_hash'), $candidate)
                ? $row
                : null;
    }

    private function revokeUuid(
        string $uuid,
        RevocationReason $reason,
        DateTimeImmutable $now,
    ): void {
        $this->database->update($this->config->sessionTable)
            ->where('uuid', $uuid)
            ->where('revoked_at', null)
            ->values([
                'revoked_at' => $this->format($now),
                'revocation_reason' => $reason->value,
            ])
            ->run();
    }

    /** @param array<array-key, mixed> $row */
    private function isActiveRow(
        array $row,
        DateTimeImmutable $now,
    ): bool {
        return ($row['revoked_at'] ?? null) === null
            && $this->date(self::stringValue($row, 'idle_expires_at')) > $now
            && $this->date(self::stringValue($row, 'absolute_expires_at')) > $now;
    }

    /** @param array<array-key, mixed> $row */
    private function hydrate(array $row): AuthSession
    {
        return new AuthSession(
            Uuid::fromString(self::stringValue($row, 'uuid')),
            Uuid::fromString(self::stringValue($row, 'subject_uuid')),
            self::decodeEvidence(self::stringValue($row, 'evidence')),
            self::intValue($row, 'credential_generation'),
            $this->date(self::stringValue($row, 'authenticated_at')),
            self::nullableDate($row['reauthenticated_at'] ?? null),
            $this->date(self::stringValue($row, 'last_active_at')),
            $this->date(self::stringValue($row, 'idle_expires_at')),
            $this->date(self::stringValue($row, 'absolute_expires_at')),
            self::decodeMetadata(self::stringValue($row, 'metadata')),
            reauthenticationEvidence: self::decodeNullableEvidence(
                $row['reauthentication_evidence'] ?? null,
            ),
        );
    }

    /**
     * Clock readings can advance between calls on the same manager.
     *
     * @phpstan-impure
     */
    private function now(): DateTimeImmutable
    {
        return $this->clock->now()->setTimezone(new DateTimeZone('UTC'));
    }

    private static function idleWindow(
        DateTimeImmutable $lastActiveAt,
        DateTimeImmutable $idleExpiresAt,
    ): DateInterval {
        $timezone = new DateTimeZone('UTC');
        $interval = $lastActiveAt->setTimezone($timezone)->diff(
            $idleExpiresAt->setTimezone($timezone),
        );
        // Timeouts are elapsed durations, not calendar month/year changes.
        // A diff always supplies total days; retain its time and microseconds.
        $interval->y = 0;
        $interval->m = 0;
        $interval->d = (int) $interval->days;

        return $interval;
    }

    private function format(DateTimeImmutable $value): string
    {
        return $value->setTimezone(new DateTimeZone('UTC'))
            ->format(DatabaseAuthSessionConfig::DATE_FORMAT);
    }

    private function date(string $value): DateTimeImmutable
    {
        return self::parseDatabaseDate(
            $value,
            'Authentication-session timestamp is invalid.',
        );
    }

    private static function nullableDate(mixed $value): ?DateTimeImmutable
    {
        if ($value === null) {
            return null;
        }

        if (!is_string($value)) {
            throw new \UnexpectedValueException(
                'Authentication-session nullable timestamp is invalid.',
            );
        }

        return self::parseDatabaseDate(
            $value,
            'Authentication-session nullable timestamp is invalid.',
        );
    }

    private static function parseDatabaseDate(
        string $value,
        string $error,
    ): DateTimeImmutable {
        $timezone = new DateTimeZone('UTC');

        foreach ([
            '!Y-m-d H:i:s.u',
            '!Y-m-d H:i:s',
        ] as $format) {
            $date = DateTimeImmutable::createFromFormat(
                $format,
                $value,
                $timezone,
            );

            if ($date instanceof DateTimeImmutable && DateTimeImmutable::getLastErrors() === false) {
                return $date;
            }
        }

        throw new \UnexpectedValueException($error);
    }

    private static function encodeEvidence(AuthenticationEvidence $evidence): string
    {
        return json_encode([
            'methods' => $evidence->methods,
            'capabilities' => $evidence->capabilities,
        ], JSON_THROW_ON_ERROR);
    }

    private static function decodeEvidence(string $json): AuthenticationEvidence
    {
        $data = json_decode($json, true, 32, JSON_THROW_ON_ERROR);

        if (
            !is_array($data)
            || !isset($data['methods'])
            || !is_array($data['methods'])
            || !isset($data['capabilities'])
            || !is_array($data['capabilities'])
        ) {
            throw new \UnexpectedValueException(
                'Persisted authentication evidence is invalid.',
            );
        }

        /** @var list<string> $methods */
        $methods = array_values(array_filter($data['methods'], 'is_string'));
        /** @var list<string> $capabilities */
        $capabilities = array_values(array_filter(
            $data['capabilities'],
            'is_string',
        ));

        if (
            $methods === []
            || count($methods) !== count($data['methods'])
            || count($capabilities) !== count($data['capabilities'])
        ) {
            throw new \UnexpectedValueException(
                'Persisted authentication evidence is invalid.',
            );
        }

        /** @var non-empty-list<string> $methods */
        return new AuthenticationEvidence($methods, $capabilities);
    }

    private static function decodeNullableEvidence(
        mixed $value,
    ): ?AuthenticationEvidence {
        if ($value === null) {
            return null;
        }

        if (!is_string($value)) {
            throw new \UnexpectedValueException(
                'Persisted reauthentication evidence is invalid.',
            );
        }

        return self::decodeEvidence($value);
    }

    /** @param array<array-key, mixed> $metadata */
    private static function encodeMetadata(array $metadata): string
    {
        return json_encode($metadata, JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION);
    }

    /** @return array<array-key, scalar|null> */
    private static function decodeMetadata(string $json): array
    {
        $metadata = json_decode($json, true, 32, JSON_THROW_ON_ERROR);

        if (!is_array($metadata)) {
            throw new \UnexpectedValueException(
                'Persisted authentication-session metadata is invalid.',
            );
        }

        $result = [];

        foreach ($metadata as $key => $value) {
            if (!is_scalar($value) && $value !== null) {
                throw new \UnexpectedValueException(
                    'Persisted authentication-session metadata is invalid.',
                );
            }

            $result[$key] = $value;
        }

        return $result;
    }

    /** @param array<array-key, mixed> $row */
    private static function stringValue(array $row, string $key): string
    {
        $value = $row[$key] ?? null;

        if (!is_string($value) && !is_int($value)) {
            throw new \UnexpectedValueException(sprintf(
                'Database column "%s" must contain a string-compatible value.',
                $key,
            ));
        }

        return (string) $value;
    }

    /** @param array<array-key, mixed> $row */
    private static function intValue(array $row, string $key): int
    {
        $value = $row[$key] ?? null;

        if (!is_int($value) && !(is_string($value) && ctype_digit($value))) {
            throw new \UnexpectedValueException(sprintf(
                'Database column "%s" must contain an integer.',
                $key,
            ));
        }

        return (int) $value;
    }
}
