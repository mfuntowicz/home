# Backup and restore

Reliability is a release condition: silent loss, duplicated effects, unreliable
restart and unbounded growth are correctness failures. This document covers what
to back up, how to encrypt recovery backups, and the tested restore procedure.
The automated proof is [restore-drill.md](restore-drill.md).

## What to back up

| Data | Location | Method |
|---|---|---|
| Durable state (instances, devices, capabilities, latest/samples, events, commands, rules, timers, overrides, grants_config, ignored, archive tables, history) | `homed` SQLite database (`--db`, default `homed.db`) | **SQLite online Backup API** — never copy a live database file alone. |
| Sealed cold-archive parts | archive spool directory (`--archive-spool-dir`) | File copy with SHA-256 digests from `archive_jobs`. |
| Paired device credentials | scoped secret file (`--secrets`, default `<db>.secrets`, mode 0600) | **Separate** from the database; back up encrypted and store the recovery key offline. |
| Local owner passkey / remote credential | `HOME_HTTP_AUTH_STATE_FILE`, `HOME_HTTP_REMOTE_CREDENTIAL_FILE` (mode 0600) | Separate secret files; back up encrypted. |
| Configuration | `--config`, `--rules` files | Plain files; not secret. |

SQLite is configured with WAL, `foreign_keys=ON` and `synchronous=FULL`. A clean
`SIGTERM` stop checkpoints and truncates the WAL, so an online backup taken after
a clean stop is consistent. The restore drill uses Python's
`sqlite3.Connection.backup` (the SQLite online Backup API) against the cleanly
stopped database and verifies `PRAGMA integrity_check`.

## Secret separation

SQLite stores only the `scope:key` reference (for example `hue:clip_v2`); the
credential value lives in the 0600 secret file or the environment. The restore
drill asserts the credential value is absent from the origin database, the
backup database, the restored database, the manifest and the logs, while the
database retains the reference. Back up the secret file **separately** from the
database and encrypt it with an established tool; keep recovery keys offline.

## age/rage backup helper contract

The repository ships a library-level encryption helper for recovery backups
(`src/archive/backup.zig`, unit-tested by
`tests/archive_test.zig` "backup encryption helper enforces its command and
offline-key contract"). It is **not** wired into the `homed` CLI; it defines the
command contract a production backup wrapper must follow.

- Tools: `age` or `rage` (default `age`, configurable `tool_path`).
- Encryption command: `<tool> -r <recipient> -o <dest> <source>`.
  - A recipient public key is **required** (`RecipientRequired` otherwise).
  - Source and destination must differ (`SamePath` otherwise).
  - The output file must exist after the run (`EncryptFailed` otherwise).
- Decryption command: `<tool> -d -i <identity> -o <restore> <encrypted>`.
  - An identity file is **required** (`IdentityRequired` otherwise) and must
    exist (`IdentityFileNotFound` otherwise).
- `require_separate_from_analytics` defaults to true: recovery backups stay
  separate from readable analytics.

Offline key contract (verbatim from the helper):

> Recovery backups are encrypted with age using the recipient's public key.
> Recovery keys (identity files) must be stored offline and never on the board.
> To restore, provide the identity file path to decryptBackup; the tool will
> decrypt locally. Never log identity file contents or pass them through remote
> APIs. Encryption uses the public recipient only; the board never needs the
> private key.

For the [systemd deployment](systemd.md), a production wrapper can encrypt a
consistent SQLite backup and the device secret file separately. Set `stamp` to
the backup identifier and `snapshot` to the SQLite online backup, not the live
database. Restore only into an empty state directory with `homed` stopped:

```sh
# Encrypt (recipient public key only; no private key on the board).
age -r "<recipient-public-key>" -o "/backup/home-${stamp}.age" "$snapshot"
age -r "<recipient-public-key>" -o "/backup/secrets-${stamp}.age" /var/lib/home/homed.secrets

# Restore (identity file supplied out-of-band, kept offline).
umask 077
age -d -i /offline/identity.txt -o /var/lib/home/homed.db "/backup/home-${stamp}.age"
age -d -i /offline/identity.txt -o /var/lib/home/homed.secrets "/backup/secrets-${stamp}.age"
chown homed:homed /var/lib/home/homed.db /var/lib/home/homed.secrets
chmod 0600 /var/lib/home/homed.db /var/lib/home/homed.secrets
```

The helper's `Executor` is injectable so tests script the tool without installing
`age`/`rage`; the drill uses the SQLite backup API directly and does not require
the external tools.

## Restore procedure

1. Stop `homed` (clean `SIGTERM`; the WAL is checkpointed).
2. Verify the backup: manifest digests, `PRAGMA integrity_check`, required tables,
   archived spool files and digests, secret file permissions and digest.
3. Restore into a **fresh** directory: database, archive spool, secret file
   (0600). Do not restore over a live database.
4. Relocate absolute archive paths: `archive_jobs.spool_path` is persisted as an
   absolute path. When restoring under a new prefix, update each row to the
   restored spool file (`UPDATE archive_jobs SET spool_path = ? WHERE id = ?`).
   Restoring at the original prefix needs no rewrite.
5. Start `homed` **without** `--config` and `--rules`: instances, rules, timers
   and overrides restore from SQLite. Verify device/capability identities, state,
   rules and archive jobs (no `missing_file`), and run `homed explain`.
6. Keep secrets out of the database: the restored secret file supplies the
   credential; the database retains only the reference.

Corrupt or missing backups must fail honestly: the drill verifies that missing
backup directories/manifests, corrupted databases (digest mismatch and SQLite
integrity), missing or corrupted archive spool files are rejected, and that
`homed` exits nonzero on a corrupt database without exposing an IPC socket or
silently recreating it.

## Remote retention

HF Buckets have **no automatic expiry**. A local purge, account disconnect, quota
error or source removal never propagates a remote delete. Local history purging
(raw telemetry, summaries) never touches remote objects. The only remote-delete
path is the explicit owner operation `homed archive delete --path … --bucket …`
with owner and reason. Local retention defaults: 30 days raw telemetry, 365 days
hourly summaries, 90 days semantic history.
