// SQLite schema for the homed durability boundary.
//
// Design notes:
// - Public IDs are 16-byte BLOBs, never process-local handles.
// - External keys from section 3 are enforced with UNIQUE constraints.
// - Values are stored as a tagged scalar (kind + payload columns) so missing
//   data (NULL kind) stays distinct from false, 0, "off" and triggers.
// - Active command grants are intentionally absent: only approved public keys
//   and local scope are persisted in grants_config.
// - archive_records.commit_seq is an AUTOINCREMENT commit-order key used by
//   archive export cursors; archive_cursors never advance over uncommitted rows.

pub const initial: []const u8 =
    \\
    \\CREATE TABLE areas (
    \\  id BLOB NOT NULL PRIMARY KEY CHECK(length(id) = 16),
    \\  parent_id BLOB REFERENCES areas(id) ON DELETE RESTRICT,
    \\  name TEXT NOT NULL CHECK(length(name) > 0),
    \\  alias TEXT,
    \\  revision INTEGER NOT NULL DEFAULT 0 CHECK(revision >= 0),
    \\  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    \\  tombstoned INTEGER NOT NULL DEFAULT 0 CHECK(tombstoned IN (0, 1)),
    \\  updated_utc_ms INTEGER NOT NULL DEFAULT 0 CHECK(updated_utc_ms >= 0)
    \\);
    \\
    \\CREATE TABLE instances (
    \\  id BLOB NOT NULL PRIMARY KEY CHECK(length(id) = 16),
    \\  integration TEXT NOT NULL CHECK(length(integration) > 0),
    \\  external_id TEXT NOT NULL CHECK(length(external_id) > 0),
    \\  config_version INTEGER NOT NULL CHECK(config_version >= 0),
    \\  config_json TEXT NOT NULL,
    \\  secret_ref TEXT,
    \\  alias TEXT,
    \\  revision INTEGER NOT NULL DEFAULT 0 CHECK(revision >= 0),
    \\  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    \\  tombstoned INTEGER NOT NULL DEFAULT 0 CHECK(tombstoned IN (0, 1)),
    \\  updated_utc_ms INTEGER NOT NULL DEFAULT 0 CHECK(updated_utc_ms >= 0),
    \\  UNIQUE(integration, external_id)
    \\);
    \\
    \\CREATE TABLE devices (
    \\  id BLOB NOT NULL PRIMARY KEY CHECK(length(id) = 16),
    \\  instance_id BLOB NOT NULL REFERENCES instances(id) ON DELETE RESTRICT,
    \\  external_device_id TEXT NOT NULL CHECK(length(external_device_id) > 0),
    \\  alias TEXT,
    \\  area_id BLOB REFERENCES areas(id) ON DELETE SET NULL,
    \\  reachability TEXT NOT NULL DEFAULT 'unknown' CHECK(reachability IN ('unknown', 'reachable', 'unreachable')),
    \\  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    \\  tombstoned INTEGER NOT NULL DEFAULT 0 CHECK(tombstoned IN (0, 1)),
    \\  revision INTEGER NOT NULL DEFAULT 0 CHECK(revision >= 0),
    \\  updated_utc_ms INTEGER NOT NULL DEFAULT 0 CHECK(updated_utc_ms >= 0),
    \\  UNIQUE(instance_id, external_device_id)
    \\);
    \\CREATE INDEX devices_instance_idx ON devices(instance_id);
    \\
    \\CREATE TABLE capabilities (
    \\  id BLOB NOT NULL PRIMARY KEY CHECK(length(id) = 16),
    \\  device_id BLOB NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    \\  endpoint TEXT NOT NULL CHECK(length(endpoint) > 0),
    \\  kind TEXT NOT NULL CHECK(length(kind) > 0),
    \\  descriptor_json TEXT NOT NULL CHECK(length(descriptor_json) > 0),
    \\  alias TEXT,
    \\  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    \\  tombstoned INTEGER NOT NULL DEFAULT 0 CHECK(tombstoned IN (0, 1)),
    \\  revision INTEGER NOT NULL DEFAULT 0 CHECK(revision >= 0),
    \\  updated_utc_ms INTEGER NOT NULL DEFAULT 0 CHECK(updated_utc_ms >= 0),
    \\  UNIQUE(device_id, endpoint, kind)
    \\);
    \\CREATE INDEX capabilities_device_idx ON capabilities(device_id);
    \\
    \\CREATE TABLE latest (
    \\  capability_id BLOB NOT NULL PRIMARY KEY REFERENCES capabilities(id) ON DELETE RESTRICT,
    \\  reported_kind TEXT CHECK(reported_kind IS NULL OR reported_kind IN ('boolean', 'integer', 'symbol', 'rgb', 'trigger')),
    \\  reported_bool INTEGER CHECK(reported_bool IS NULL OR reported_bool IN (0, 1)),
    \\  reported_int INTEGER,
    \\  reported_symbol TEXT,
    \\  reported_rgb BLOB CHECK(reported_rgb IS NULL OR length(reported_rgb) = 3),
    \\  desired_kind TEXT CHECK(desired_kind IS NULL OR desired_kind IN ('boolean', 'integer', 'symbol', 'rgb', 'trigger')),
    \\  desired_bool INTEGER CHECK(desired_bool IS NULL OR desired_bool IN (0, 1)),
    \\  desired_int INTEGER,
    \\  desired_symbol TEXT,
    \\  desired_rgb BLOB CHECK(desired_rgb IS NULL OR length(desired_rgb) = 3),
    \\  pending_command_id BLOB CHECK(pending_command_id IS NULL OR length(pending_command_id) = 16),
    \\  quality TEXT NOT NULL DEFAULT 'unknown' CHECK(quality IN ('unknown', 'restored', 'confirmed', 'estimated', 'assumed', 'stale', 'unavailable')),
    \\  source TEXT NOT NULL DEFAULT 'unknown' CHECK(source IN ('unknown', 'driver', 'restored', 'command', 'external')),
    \\  observed_utc_ms INTEGER NOT NULL DEFAULT 0 CHECK(observed_utc_ms >= 0),
    \\  receipt_mono_ms INTEGER NOT NULL DEFAULT 0 CHECK(receipt_mono_ms >= 0),
    \\  revision INTEGER NOT NULL DEFAULT 0 CHECK(revision >= 0),
    \\  observation_seq INTEGER NOT NULL DEFAULT 0 CHECK(observation_seq >= 0),
    \\  updated_utc_ms INTEGER NOT NULL DEFAULT 0 CHECK(updated_utc_ms >= 0)
    \\);
    \\
    \\CREATE TABLE samples (
    \\  capability_id BLOB NOT NULL REFERENCES capabilities(id) ON DELETE RESTRICT,
    \\  observed_utc_ms INTEGER NOT NULL CHECK(observed_utc_ms >= 0),
    \\  sequence INTEGER NOT NULL CHECK(sequence >= 0),
    \\  value_kind TEXT NOT NULL CHECK(value_kind IN ('boolean', 'integer', 'symbol', 'rgb', 'trigger')),
    \\  bool_value INTEGER CHECK(bool_value IS NULL OR bool_value IN (0, 1)),
    \\  int_value INTEGER,
    \\  symbol_value TEXT,
    \\  rgb_value BLOB CHECK(rgb_value IS NULL OR length(rgb_value) = 3),
    \\  quality TEXT NOT NULL CHECK(quality IN ('unknown', 'restored', 'confirmed', 'estimated', 'assumed', 'stale', 'unavailable')),
    \\  source TEXT NOT NULL CHECK(source IN ('unknown', 'driver', 'restored', 'command', 'external')),
    \\  PRIMARY KEY (capability_id, observed_utc_ms, sequence)
    \\);
    \\
    \\CREATE TABLE events (
    \\  id INTEGER PRIMARY KEY AUTOINCREMENT,
    \\  utc_ms INTEGER NOT NULL CHECK(utc_ms >= 0),
    \\  kind TEXT NOT NULL CHECK(length(kind) > 0),
    \\  capability_id BLOB REFERENCES capabilities(id) ON DELETE RESTRICT,
    \\  actor TEXT,
    \\  cause_event_id INTEGER REFERENCES events(id) ON DELETE SET NULL,
    \\  correlation_id TEXT,
    \\  request_id TEXT,
    \\  payload_redacted_json TEXT NOT NULL DEFAULT '{}'
    \\);
    \\CREATE INDEX events_utc_idx ON events(utc_ms, id);
    \\
    \\CREATE TABLE commands (
    \\  principal TEXT NOT NULL CHECK(length(principal) > 0),
    \\  command_id BLOB NOT NULL CHECK(length(command_id) = 16),
    \\  fingerprint BLOB NOT NULL CHECK(length(fingerprint) = 32),
    \\  capability_id BLOB NOT NULL REFERENCES capabilities(id) ON DELETE RESTRICT,
    \\  status TEXT NOT NULL CHECK(status IN ('accepted', 'submitted', 'confirmed', 'assumed', 'unknown', 'failed', 'rejected', 'expired', 'conflict')),
    \\  request_redacted_json TEXT NOT NULL DEFAULT '{}',
    \\  outcome_redacted_json TEXT,
    \\  created_utc_ms INTEGER NOT NULL CHECK(created_utc_ms >= 0),
    \\  updated_utc_ms INTEGER NOT NULL CHECK(updated_utc_ms >= 0),
    \\  accepted_utc_ms INTEGER,
    \\  submitted_utc_ms INTEGER,
    \\  completed_utc_ms INTEGER,
    \\  PRIMARY KEY (principal, command_id)
    \\);
    \\CREATE INDEX commands_capability_idx ON commands(capability_id);
    \\CREATE INDEX commands_created_idx ON commands(created_utc_ms);
    \\
    \\CREATE TABLE rules (
    \\  id TEXT NOT NULL PRIMARY KEY CHECK(length(id) > 0),
    \\  version INTEGER NOT NULL CHECK(version >= 0),
    \\  definition_json TEXT NOT NULL,
    \\  owner TEXT NOT NULL CHECK(length(owner) > 0),
    \\  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    \\  tombstoned INTEGER NOT NULL DEFAULT 0 CHECK(tombstoned IN (0, 1)),
    \\  updated_utc_ms INTEGER NOT NULL DEFAULT 0 CHECK(updated_utc_ms >= 0)
    \\);
    \\
    \\CREATE TABLE timers (
    \\  id TEXT NOT NULL PRIMARY KEY CHECK(length(id) > 0),
    \\  owner TEXT NOT NULL CHECK(length(owner) > 0),
    \\  rule_id TEXT REFERENCES rules(id) ON DELETE CASCADE,
    \\  due_utc_ms INTEGER NOT NULL CHECK(due_utc_ms >= 0),
    \\  restart_behavior TEXT NOT NULL CHECK(restart_behavior IN ('skip_missed', 'fire_once', 'reschedule')),
    \\  target_revision INTEGER NOT NULL DEFAULT 0 CHECK(target_revision >= 0),
    \\  definition_json TEXT NOT NULL DEFAULT '{}',
    \\  updated_utc_ms INTEGER NOT NULL DEFAULT 0 CHECK(updated_utc_ms >= 0)
    \\);
    \\CREATE INDEX timers_due_idx ON timers(due_utc_ms, id);
    \\
    \\CREATE TABLE overrides (
    \\  id TEXT NOT NULL PRIMARY KEY CHECK(length(id) > 0),
    \\  capability_id BLOB NOT NULL REFERENCES capabilities(id) ON DELETE RESTRICT,
    \\  owner TEXT NOT NULL CHECK(length(owner) > 0),
    \\  version INTEGER NOT NULL DEFAULT 0 CHECK(version >= 0),
    \\  target_revision INTEGER NOT NULL DEFAULT 0 CHECK(target_revision >= 0),
    \\  definition_json TEXT NOT NULL DEFAULT '{}',
    \\  expires_utc_ms INTEGER CHECK(expires_utc_ms IS NULL OR expires_utc_ms >= 0),
    \\  updated_utc_ms INTEGER NOT NULL DEFAULT 0 CHECK(updated_utc_ms >= 0)
    \\);
    \\CREATE INDEX overrides_capability_idx ON overrides(capability_id);
    \\
    \\-- Approved remote public keys and local scope only. Active 15-minute grants
    \\-- stay in RAM and are never persisted.
    \\CREATE TABLE grants_config (
    \\  id TEXT NOT NULL PRIMARY KEY CHECK(length(id) > 0),
    \\  public_key TEXT NOT NULL CHECK(length(public_key) > 0),
    \\  local_scope_json TEXT NOT NULL,
    \\  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    \\  revision INTEGER NOT NULL DEFAULT 0 CHECK(revision >= 0),
    \\  created_utc_ms INTEGER NOT NULL DEFAULT 0 CHECK(created_utc_ms >= 0),
    \\  updated_utc_ms INTEGER NOT NULL DEFAULT 0 CHECK(updated_utc_ms >= 0)
    \\);
    \\
    \\CREATE TABLE ignored (
    \\  integration TEXT NOT NULL CHECK(length(integration) > 0),
    \\  external_identity TEXT NOT NULL CHECK(length(external_identity) > 0),
    \\  ignored_utc_ms INTEGER NOT NULL CHECK(ignored_utc_ms >= 0),
    \\  PRIMARY KEY (integration, external_identity)
    \\);
    \\
    \\CREATE TABLE archive_jobs (
    \\  id TEXT NOT NULL PRIMARY KEY CHECK(length(id) > 0),
    \\  stream TEXT NOT NULL CHECK(length(stream) > 0),
    \\  day_utc TEXT NOT NULL CHECK(length(day_utc) > 0),
    \\  part INTEGER NOT NULL CHECK(part >= 0),
    \\  range_start_seq INTEGER NOT NULL CHECK(range_start_seq >= 0),
    \\  range_end_seq INTEGER NOT NULL CHECK(range_end_seq >= range_start_seq),
    \\  byte_length INTEGER NOT NULL CHECK(byte_length >= 0),
    \\  row_count INTEGER NOT NULL CHECK(row_count >= 0),
    \\  sha256_hex TEXT NOT NULL CHECK(length(sha256_hex) = 64),
    \\  status TEXT NOT NULL CHECK(status IN ('sealed', 'uploading', 'verified', 'failed', 'missing_file')),
    \\  spool_path TEXT NOT NULL DEFAULT '',
    \\  receipt_json TEXT,
    \\  created_utc_ms INTEGER NOT NULL DEFAULT 0 CHECK(created_utc_ms >= 0),
    \\  updated_utc_ms INTEGER NOT NULL DEFAULT 0 CHECK(updated_utc_ms >= 0),
    \\  UNIQUE(stream, day_utc, part)
    \\);
    \\CREATE INDEX archive_jobs_status_idx ON archive_jobs(status, updated_utc_ms);
    \\
    \\CREATE TABLE archive_records (
    \\  commit_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    \\  stream TEXT NOT NULL CHECK(length(stream) > 0),
    \\  kind TEXT NOT NULL CHECK(length(kind) > 0),
    \\  utc_ms INTEGER NOT NULL CHECK(utc_ms >= 0),
    \\  payload_json TEXT NOT NULL
    \\);
    \\CREATE INDEX archive_records_stream_idx ON archive_records(stream, commit_seq);
    \\
    \\CREATE TABLE archive_cursors (
    \\  stream TEXT NOT NULL PRIMARY KEY CHECK(length(stream) > 0),
    \\  commit_seq INTEGER NOT NULL CHECK(commit_seq >= 0),
    \\  updated_utc_ms INTEGER NOT NULL DEFAULT 0 CHECK(updated_utc_ms >= 0)
    \\);
    \\
;

/// Version 2: hourly/daily aggregates, dirty-bucket tracking and persisted
/// maintenance counters. Raw telemetry remains in `samples`; semantic history
/// remains in `events` and `commands`. Archive tables are never pruned here.
/// Aggregated gauge averages are stored as fixed-point micro-units so the
/// storage layer can keep exact integer bindings through the SQLite wrapper.
pub const history: []const u8 =
    \\
    \\CREATE TABLE history_summaries (
    \\  capability_id BLOB NOT NULL REFERENCES capabilities(id) ON DELETE RESTRICT,
    \\  resolution TEXT NOT NULL CHECK(resolution IN ('hourly', 'daily')),
    \\  bucket_start_utc_ms INTEGER NOT NULL CHECK(bucket_start_utc_ms >= 0),
    \\  bucket_end_utc_ms INTEGER NOT NULL CHECK(bucket_end_utc_ms > bucket_start_utc_ms),
    \\  sample_count INTEGER NOT NULL CHECK(sample_count >= 0),
    \\  coverage_ms INTEGER NOT NULL DEFAULT 0 CHECK(coverage_ms >= 0),
    \\  average_micros INTEGER,
    \\  min_value INTEGER,
    \\  max_value INTEGER,
    \\  duration_true_ms INTEGER NOT NULL DEFAULT 0 CHECK(duration_true_ms >= 0),
    \\  duration_false_ms INTEGER NOT NULL DEFAULT 0 CHECK(duration_false_ms >= 0),
    \\  delta_value INTEGER,
    \\  reset_count INTEGER NOT NULL DEFAULT 0 CHECK(reset_count >= 0),
    \\  last_kind TEXT NOT NULL CHECK(last_kind IN ('boolean', 'integer', 'symbol', 'rgb', 'trigger')),
    \\  last_bool INTEGER CHECK(last_bool IS NULL OR last_bool IN (0, 1)),
    \\  last_int INTEGER,
    \\  last_symbol TEXT,
    \\  last_rgb BLOB CHECK(last_rgb IS NULL OR length(last_rgb) = 3),
    \\  quality TEXT NOT NULL CHECK(quality IN ('unknown', 'restored', 'confirmed', 'estimated', 'assumed', 'stale', 'unavailable')),
    \\  source TEXT NOT NULL CHECK(source IN ('unknown', 'driver', 'restored', 'command', 'external')),
    \\  built_utc_ms INTEGER NOT NULL DEFAULT 0 CHECK(built_utc_ms >= 0),
    \\  PRIMARY KEY (capability_id, resolution, bucket_start_utc_ms)
    \\);
    \\CREATE INDEX history_summaries_retention_idx ON history_summaries(bucket_start_utc_ms, resolution);
    \\
    \\CREATE TABLE history_dirty (
    \\  capability_id BLOB NOT NULL REFERENCES capabilities(id) ON DELETE CASCADE,
    \\  resolution TEXT NOT NULL CHECK(resolution IN ('hourly', 'daily')),
    \\  bucket_start_utc_ms INTEGER NOT NULL CHECK(bucket_start_utc_ms >= 0),
    \\  marked_utc_ms INTEGER NOT NULL CHECK(marked_utc_ms >= 0),
    \\  PRIMARY KEY (capability_id, resolution, bucket_start_utc_ms)
    \\);
    \\CREATE INDEX history_dirty_order_idx ON history_dirty(bucket_start_utc_ms, capability_id, resolution);
    \\
    \\CREATE INDEX samples_observed_idx ON samples(observed_utc_ms);
    \\
    \\CREATE TABLE history_counters (
    \\  id INTEGER PRIMARY KEY CHECK(id = 1),
    \\  purge_runs INTEGER NOT NULL DEFAULT 0 CHECK(purge_runs >= 0),
    \\  purged_raw_rows INTEGER NOT NULL DEFAULT 0 CHECK(purged_raw_rows >= 0),
    \\  purged_hourly_rows INTEGER NOT NULL DEFAULT 0 CHECK(purged_hourly_rows >= 0),
    \\  purged_daily_rows INTEGER NOT NULL DEFAULT 0 CHECK(purged_daily_rows >= 0),
    \\  purged_events INTEGER NOT NULL DEFAULT 0 CHECK(purged_events >= 0),
    \\  purged_commands INTEGER NOT NULL DEFAULT 0 CHECK(purged_commands >= 0),
    \\  summary_rebuilds INTEGER NOT NULL DEFAULT 0 CHECK(summary_rebuilds >= 0),
    \\  last_purge_utc_ms INTEGER NOT NULL DEFAULT 0 CHECK(last_purge_utc_ms >= 0),
    \\  last_build_utc_ms INTEGER NOT NULL DEFAULT 0 CHECK(last_build_utc_ms >= 0)
    \\);
    \\INSERT INTO history_counters (id) VALUES (1);
    \\
;
