# Restore drill

`tests/restore_drill.py` proves the §12 requirement "test restore on a clean
installation" against the real built `homed` binary, offline and deterministically.
It is the automated counterpart of [backup-restore.md](backup-restore.md).

## Run

```sh
python3 tests/restore_drill.py
```

Requires `zig-out/bin/homed` (run `zig build` first). Standard library only; no
network, no real devices, no `age`/`rage` installation. Temporary directories and
child processes are cleaned up in a `finally` block. The script prints one
`[PASS]`/`[FAIL]` line per check and exits `0` only when every check passes.

## What it proves

1. **Seed a real instance.** Boot `homed` with a Hue simulator instance, a
   persisted hallway rule and cold-archive sealing enabled. Drive the rule
   (motion true + low lux → lamp on) so devices, capabilities, a confirmed
   observation, events, a persisted rule and a locally sealed archive part exist.
2. **Backup without a raw live copy.** After a clean `SIGTERM` stop (WAL
   checkpointed), take a backup with SQLite's online Backup API
   (`sqlite3.Connection.backup`), copy the sealed archive spool, and record
   SHA-256 digests in a manifest. The paired credential is kept in a separate
   mode-0600 secret file, never in SQLite.
3. **Restore into a fresh directory.** Verify the backup (manifest digests,
   `PRAGMA integrity_check`, required tables, archive digests, secret file
   permissions), copy it into a new empty directory, and relocate the absolute
   `archive_jobs.spool_path` references to the restored spool.
4. **Start `homed` with no `--config` and no `--rules`.** Instances, rules,
   timers and overrides restore from SQLite alone. Verify device and capability
   identities, the confirmed lamp-power observation, the persisted rule, the
   event history count, `homed explain --rule hallway` output, and that archive
   jobs keep their digests and are not marked `missing_file`.
5. **Secret separation.** Assert the credential value is absent from the origin
   database, the backup database, the restored database, the manifest and both
   logs, while the database retains only the `hue:clip_v2` reference and the
   separate secret file supplies the value (mode 0600).
6. **Honest failures.** Missing backup directory, missing manifest, corrupted
   database (digest mismatch), structurally corrupt database (SQLite integrity
   check), missing archive spool file and corrupted archive spool file are all
   rejected with a clear error. `homed` started on a corrupt database exits
   nonzero, exposes no IPC socket and does not silently recreate the database.

## Observed results (development host)

Run on the WSL2 x86_64 development host (kernel `6.18.58.1-microsoft-standard-WSL2`,
Fedora Linux 45 WSL) with the deterministic simulator. **This is a host
simulation, not board hardware.**

```text
$ python3 tests/restore_drill.py
...
[PASS] restore drill completed
EXIT=0
```

All checks passed (60 `[PASS]` lines, no `[FAIL]`), in roughly 3.5 s per run,
including two sealed archive jobs (`numeric_telemetry__2023-11-14__part-0001.jsonl`
and `semantic_events__2023-11-14__part-0001.jsonl`). The run was repeated to
confirm determinism and that no temporary directories or `homed` processes were
left behind.

Representative assertions that passed:

- `origin database persists the hallway rule`
- `backup manifest lists sealed archive files`
- `SQLite online backup passes integrity_check`
- `restored database preserves persisted rules`
- `homed boot keeps restored device identities`
- `restored rules match after boot without --rules`
- `archive job … is not marked missing_file`
- `archive job … relocated into the restored spool`
- `credential value absent from backup database`
- `database retains only the scoped secret reference`
- `homed exits nonzero on a corrupt database`
- `homed does not silently overwrite or recreate a corrupt database`

## Limitations

- The drill runs against the simulated Hue device and file-driven clock on the
  development host; it does not exercise physical devices, real SQLite flash
  behavior, io_uring, BlueZ or the board filesystem.
- It validates the SQLite online-backup path and the archive-spool/sealing path.
  The `age`/`rage` encryption helper is a library-level contract (see
  [backup-restore.md](backup-restore.md)) and is not wired into the `homed` CLI;
  the drill documents and checks the secret-file separation rather than invoking
  an external encryption tool.
- Board-hardware restore (VENTUNO Q, AArch64, real NVMe/flash flush behavior) is
  unverified in this environment.
