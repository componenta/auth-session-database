<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Database;

use Componenta\Auth\Session\Database\Exception\IssuanceCompensationException;
use Componenta\Auth\Session\Database\Internal\PreAuthenticationCleanup;
use Componenta\Auth\Session\Exception\PreAuthenticationLimitExceeded;
use Componenta\Auth\Session\PreAuthenticationCredential;
use Componenta\Auth\Session\PreAuthenticationGrant;
use Componenta\Auth\Session\PreAuthenticationManagerInterface;
use Componenta\Auth\Session\PreAuthenticationRequestToken;
use Componenta\Auth\Session\PreAuthenticationTransaction;
use Componenta\Identity\Uuid;
use Componenta\Identity\UuidFactoryInterface;
use Cycle\Database\DatabaseInterface;
use Cycle\Database\Injection\Fragment;
use DateTimeImmutable;
use DateTimeZone;
use Psr\Clock\ClockInterface;

final readonly class DatabasePreAuthenticationManager implements
    PreAuthenticationManagerInterface
{
    private const int ADMISSION_ID = 1;
    private const int ADMISSION_WINDOW_SECONDS = 60;
    private const int ISSUANCE_CLEANUP_BATCH = 100;

    public function __construct(
        private DatabaseInterface $database,
        private UuidFactoryInterface $uuids,
        private ClockInterface $clock,
        private CredentialKeyring $keyring,
        private DatabaseAuthSessionConfig $config = new DatabaseAuthSessionConfig(),
    ) {}

    #[\Override]
    public function create(int $ttlSeconds = 300): PreAuthenticationGrant
    {
        if ($ttlSeconds < 30 || $ttlSeconds > 1800) {
            throw new \InvalidArgumentException(
                'Pre-authentication TTL must be between 30 and 1800 seconds.',
            );
        }

        $grant = $this->database->transaction(function () use ($ttlSeconds): PreAuthenticationGrant|PreAuthenticationLimitExceeded {
            $this->lockAdmission();
            $now = $this->now();
            $limit = $this->reserveIssuance($now->getTimestamp());

            if ($limit !== null) {
                return $limit;
            }

            PreAuthenticationCleanup::expired(
                $this->database,
                $this->config->preAuthenticationTable,
                $this->format($now),
                self::ISSUANCE_CLEANUP_BATCH,
            );

            if ($this->capacityReached()) {
                // Commit the bounded cleanup and rate reservation even if the table is still full.
                return new PreAuthenticationLimitExceeded(1, capacityExceeded: true);
            }

            return $this->issue($ttlSeconds);
        });

        if ($grant instanceof PreAuthenticationLimitExceeded) {
            throw $grant;
        }

        try {
            if ($grant->transaction->expiresAt <= $this->now()) {
                throw new \RuntimeException('Pre-authentication transaction expired before issuance completed.');
            }
        } catch (\Throwable $exception) {
            // Cancel only this unpublished transaction. Do not depend on
            // reading the clock again, including when the clock itself failed.
            try {
                $this->database->delete($this->config->preAuthenticationTable)
                    ->where('uuid', $grant->transaction->uuid->toString())
                    ->where('credential_hash', $this->keyring->hashPreAuthenticationCredential($grant->credential))
                    ->where('request_token_hash', $this->keyring->hashPreAuthenticationRequestToken($grant->requestToken))
                    ->run();
            } catch (\Throwable $cleanupFailure) {
                throw new IssuanceCompensationException($exception, $cleanupFailure);
            }

            throw $exception;
        }

        return $grant;
    }

    #[\Override]
    public function verify(
        #[\SensitiveParameter]
        PreAuthenticationCredential $credential,
        #[\SensitiveParameter]
        PreAuthenticationRequestToken $requestToken,
    ): ?PreAuthenticationTransaction {
        $row = $this->matchingRow($credential, $requestToken);

        if ($row === null) {
            return null;
        }

        return new PreAuthenticationTransaction(
            Uuid::fromString(self::stringValue($row, 'uuid')),
            $this->date(self::stringValue($row, 'created_at')),
            $this->date(self::stringValue($row, 'expires_at')),
        );
    }

    #[\Override]
    public function consume(
        #[\SensitiveParameter]
        PreAuthenticationCredential $credential,
        #[\SensitiveParameter]
        PreAuthenticationRequestToken $requestToken,
    ): ?PreAuthenticationTransaction {
        $row = $this->matchingRow($credential, $requestToken);

        if ($row === null) {
            return null;
        }

        $now = $this->now();
        $uuid = self::stringValue($row, 'uuid');
        $credentialHash = self::stringValue($row, 'credential_hash');
        $requestHash = self::stringValue($row, 'request_token_hash');
        $affected = $this->database->delete(
            $this->config->preAuthenticationTable,
        )
            ->where('uuid', $uuid)
            ->where('credential_hash', $credentialHash)
            ->where('request_token_hash', $requestHash)
            ->where('expires_at', '>', $this->format($now))
            ->run();

        if ($affected !== 1) {
            return null;
        }

        // A delete may have waited for a conflicting transaction after the
        // timestamp was bound. An expired proof must not authorize the caller.
        if ($this->date(self::stringValue($row, 'expires_at')) <= $this->now()) {
            return null;
        }

        return new PreAuthenticationTransaction(
            Uuid::fromString($uuid),
            $this->date(self::stringValue($row, 'created_at')),
            $this->date(self::stringValue($row, 'expires_at')),
        );
    }

    /** @return array<array-key, mixed>|null */
    private function matchingRow(
        #[\SensitiveParameter]
        PreAuthenticationCredential $credential,
        #[\SensitiveParameter]
        PreAuthenticationRequestToken $requestToken,
    ): ?array {
        $credentialCandidates = $this->keyring
            ->preAuthenticationCredentialCandidates($credential);
        $row = $this->database->select()->withDriver(
            $this->database->getDriver(DatabaseInterface::WRITE),
            $this->database->getPrefix(),
        )
            ->from($this->config->preAuthenticationTable)
            ->where(
                'credential_hash',
                'IN',
                array_values($credentialCandidates),
            )
            ->run()
            ->fetch();

        if (!is_array($row)) {
            return null;
        }

        $now = $this->now();
        $expiresAt = $this->date(self::stringValue($row, 'expires_at'));

        if ($expiresAt <= $now) {
            $this->deleteRow(self::stringValue($row, 'uuid'));
            return null;
        }

        $credentialKeyId = self::stringValue($row, 'credential_key_id');
        $credentialHash = $credentialCandidates[$credentialKeyId] ?? null;

        if (
            !is_string($credentialHash)
            || !hash_equals(
                self::stringValue($row, 'credential_hash'),
                $credentialHash,
            )
        ) {
            return null;
        }

        $requestKeyId = self::stringValue($row, 'request_token_key_id');

        try {
            $requestHash = $this->keyring->hashPreAuthenticationRequestToken(
                $requestToken,
                $requestKeyId,
            );
        } catch (\InvalidArgumentException) {
            return null;
        }

        if (
            !hash_equals(
                self::stringValue($row, 'request_token_hash'),
                $requestHash,
            )
        ) {
            return null;
        }

        return $row;
    }

    public function cleanup(int $limit = 1000): int
    {
        if ($limit < 1 || $limit > 10_000) {
            throw new \InvalidArgumentException(
                'Pre-authentication cleanup limit must be between 1 and 10000.',
            );
        }

        return PreAuthenticationCleanup::expired(
            $this->database,
            $this->config->preAuthenticationTable,
            $this->format($this->now()),
            $limit,
        );
    }

    private function lockAdmission(): void
    {
        // A write acquires SQLite's write lock before any admission reads. On
        // other supported databases it serializes writers on the same row.
        $affected = $this->database->update($this->config->preAuthenticationAdmissionTable)
            ->where('id', self::ADMISSION_ID)
            ->values(['lock_version' => new Fragment('lock_version + 1')])
            ->run();

        if ($affected !== 1) {
            throw new \RuntimeException('Pre-authentication admission row is missing. Apply the admission schema migration.');
        }
    }

    private function reserveIssuance(int $now): ?PreAuthenticationLimitExceeded
    {
        $rows = $this->database->select(['window_ends_at', 'request_count'])->withDriver(
            $this->database->getDriver(DatabaseInterface::WRITE),
            $this->database->getPrefix(),
        )
            ->from($this->config->preAuthenticationAdmissionTable)
            ->where('id', self::ADMISSION_ID)
            ->forUpdate()
            ->run()
            ->fetchAll();
        $row = $rows[0] ?? null;

        if (!is_array($row)) {
            throw new \RuntimeException('Could not read the locked pre-authentication admission row.');
        }

        $windowEndsAt = self::intValue($row, 'window_ends_at');
        $requests = self::intValue($row, 'request_count');

        if ($requests === 0 || $now >= $windowEndsAt) {
            $requests = 0;
            $windowEndsAt = $now + self::ADMISSION_WINDOW_SECONDS;
        }

        if ($requests >= $this->config->preAuthenticationRequestsPerMinute) {
            return new PreAuthenticationLimitExceeded($windowEndsAt - $now);
        }

        $this->database->update($this->config->preAuthenticationAdmissionTable)
            ->where('id', self::ADMISSION_ID)
            ->values([
                'window_ends_at' => $windowEndsAt,
                'request_count' => $requests + 1,
            ])
            ->run();

        return null;
    }

    private function capacityReached(): bool
    {
        // The last permitted row bounds the scan even when migrating a larger
        // table. A locking read avoids an older MySQL transaction snapshot.
        return $this->database->select('uuid')->withDriver(
            $this->database->getDriver(DatabaseInterface::WRITE),
            $this->database->getPrefix(),
        )
            ->from($this->config->preAuthenticationTable)
            ->orderBy('uuid', 'ASC')
            ->offset($this->config->preAuthenticationMaximumTransactions - 1)
            ->limit(1)
            ->forUpdate()
            ->run()
            ->fetchAll() !== [];
    }

    private function issue(int $ttlSeconds): PreAuthenticationGrant
    {
        $now = $this->now();
        $expiresAt = $now->modify(sprintf('+%d seconds', $ttlSeconds));
        $uuid = $this->uuids->generate();
        $credential = PreAuthenticationCredential::generate();
        $requestToken = PreAuthenticationRequestToken::generate();
        $keyId = $this->keyring->currentKeyId;

        $this->database->insert($this->config->preAuthenticationTable)->values([
            'uuid' => $uuid->toString(),
            'credential_hash' => $this->keyring->hashPreAuthenticationCredential($credential),
            'credential_key_id' => $keyId,
            'request_token_hash' => $this->keyring->hashPreAuthenticationRequestToken($requestToken),
            'request_token_key_id' => $keyId,
            'created_at' => $this->format($now),
            'expires_at' => $this->format($expiresAt),
        ])->run();

        if ($expiresAt <= $this->now()) {
            throw new \RuntimeException('Pre-authentication transaction expired before issuance completed.');
        }

        return new PreAuthenticationGrant(
            new PreAuthenticationTransaction($uuid, $now, $expiresAt),
            $credential,
            $requestToken,
        );
    }

    private function deleteRow(string $uuid): void
    {
        $this->database->delete($this->config->preAuthenticationTable)
            ->where('uuid', $uuid)
            ->run();
    }

    private function now(): DateTimeImmutable
    {
        return $this->clock->now()->setTimezone(new DateTimeZone('UTC'));
    }

    private function format(DateTimeImmutable $date): string
    {
        return $date->setTimezone(new DateTimeZone('UTC'))
            ->format(DatabaseAuthSessionConfig::DATE_FORMAT);
    }

    private function date(string $value): DateTimeImmutable
    {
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

        throw new \UnexpectedValueException(
            'Pre-authentication timestamp is invalid.',
        );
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
        $value = self::stringValue($row, $key);
        $integer = filter_var($value, FILTER_VALIDATE_INT);

        if (!is_int($integer)) {
            throw new \UnexpectedValueException('Pre-authentication admission value must be an integer.');
        }

        return $integer;
    }
}
