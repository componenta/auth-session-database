# Componenta Auth Session Database

Cycle Database persistence for `componenta/auth-session`.

Version 2.1 requires `componenta/auth ^5.0`, `componenta/auth-session ^2.1`,
`componenta/clock ^2.1` and `componenta/identity ^1.3`.

The shared evidence decoder reads existing rows without a migration. SQL NULL
is valid for absent reauthentication evidence. A JSON null is invalid.

Session creation validates metadata before insertion. The issued session and
the database row share one snapshot, including when a callback changes a
referenced input value while the database write is in progress.

Security properties:

- raw `SessionCredential` values are never stored;
- credential lookup uses domain-separated HMAC-SHA-256 with key IDs;
- rotation updates one stable session UUID/generation atomically;
- replaced credential hashes become short-lived revocation-only tombstones;
- tombstones never authenticate and exist only for stale logout/revocation races;
- create/revoke-all operations serialize through a per-subject lock row.

## Authentication timestamps and schema

The installation schemas use `authenticated_at` as the initial login time.
The session model, persistence, and oldest-session ordering all use this value;
credential rotation preserves it. There is no `auth_sessions.created_at` column.
The independent `created_at` of pre-authentication transactions is retained.

A delayed `touch()` cannot renew an expired session. Its conditional UPDATE is
checked against the original idle and absolute deadlines before commit; a late
write rolls back its own transaction or savepoint, preserving the caller's other
changes. A renewal accepted before the old deadline remains valid if the COMMIT
acknowledgment arrives later. This adds transaction control without another SELECT.

Rotation rechecks the original session and the replacement at the same instant
after its UPDATE, before commit. The new idle deadline includes the absolute cap.
If either session has expired, rotation throws `InvalidArgumentException`
and rolls back both the new credential generation and its revocation tombstone.
When only the replacement has expired, the original credential remains valid.
Use explicit revocation when access must end even if rotation fails.
The caller's outer transaction is preserved through a savepoint. A timely
rotation remains valid if only the COMMIT acknowledgment is delayed; the check
adds no SQL queries and does not extend the lifetime of an expired session.

A `touch()` at or before the observed activity time has no effect. Rotation uses
the later of the local clock and the loaded row's activity time, including when
the caller holds an older snapshot. This preserves the session's timeline across
clock skew without failing after a reauthentication proof has been consumed.
A reauthentication time ahead of the wall clock does not satisfy a freshness
requirement until that clock catches up. Non-reauthentication rotation still
cannot extend the absolute expiry.

The registry's `all()` rechecks expiry at the end of the read. All results share
one cutoff even when the query took long enough for a session to expire.

Applications using a pre-1.0 development snapshot must update their schema
migration to remove `auth_sessions.created_at`. Preserve `authenticated_at` and
all other session data. The package does not run migrations or modify an
application's database on installation.

Pre-authentication consumption rejects a proof that expires while its atomic
claim is waiting for the database. Such a proof cannot authorize the caller even
when the request began before its expiry.

### Initial session issuance deadline

Session creation checks the new session's idle deadline after its insert,
inside the transaction. Late writes roll back both insertion and any session
evictions from the concurrency policy. A second check follows transaction
completion; if that boundary is too late, the exact new grant is revoked
without restoring previously committed evictions. A clock failure after
transaction completion also compensates the exact grant using its known
issuance time. The failure propagates, including compensation failures.

Pre-authentication creation also checks the deadline after persistence. If
issuance fails or expires after the row is written, the exact unpublished
transaction is deleted by UUID and both credential hashes. Other transactions
are not cancelled; no second clock reading is needed for compensation.

### Pre-authentication admission

The database manager admits up to 600 issuance attempts per 60-second window
and stops new issuance once the table reaches 10,000 pre-authentication rows.
Set `preAuthenticationRequestsPerMinute` and
`preAuthenticationMaximumTransactions` on `DatabaseAuthSessionConfig` to change
these limits. Use the same values and admission table for all processes writing
to a given transaction table. Consuming a transaction frees storage capacity
while the window continues to count its issuance.

Each admitted attempt can remove up to 100 expired transactions before checking
capacity. `DatabaseAuthSessionHousekeeper::cleanup()` includes the pre-authentication
table in its shared deletion budget. At an issuance limit, `create()` throws
`PreAuthenticationLimitExceeded` with a retry delay in seconds.

Fresh installations use the complete schema in `resources/schema`. For an
existing installation, apply the matching `pre-authentication-admission-*.sql`
script in `resources/migrations` before deploying the new manager to every writer.
The migration adds and initializes a singleton admission table. It preserves
existing transactions and safely preserves the admission state when rerun.
For installations with custom table names or a database prefix, use the
configured physical name of `preAuthenticationAdmissionTable` in the migration.

Grant compensation matches the session UUID, subject, generation and the
credential hash paired with its stored key identifier in a single conditional
UPDATE. If the clock fails, compensation uses the grant's last observed activity
as a fallback revocation marker; it does not represent the exact failure time.
A stale or inconsistent grant cannot revoke a newer generation.

Logout using a replaced credential also verifies that the tombstone hash
belongs to the tombstone's recorded key ID. A mismatched or retired key
identifier cannot authorize revocation of the successor. A valid tombstone
continues to revoke the stable session, including after key rotation.
