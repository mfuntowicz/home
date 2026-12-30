//! Connector-only files. Never read a live database, event log or path from a
//! peer. Only one blocking writer runs, with at most one newer checkpoint.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio::task::{JoinHandle, spawn_blocking};

use super::connector::{Audience, Counters};
use super::{MAX_FRAME_BYTES, MeterHistory, Rows, validate_rows, validate_stored_rows};

const CACHE: &str = "history.json";
const TEMP: &str = "history.json.tmp";
const SEED: &str = "seed.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Checkpoint {
    pub publisher: [u8; 32],
    pub audience: Audience,
    pub board: String,
    pub epoch: String,
    pub meter: Option<MeterHistory>,
    pub dns_source: Option<[u8; 32]>,
    pub dns: Rows,
    pub baseline: Option<Counters>,
}

// A torn or damaged cache (including a changed but parseable number) cannot
// produce readings. This detects corruption; authorization comes from the
// private directory and exact live binding, never from a digest.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    sha256: [u8; 32],
    data: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Seed {
    pub targets: [String; 3],
    pub rows: Rows,
}

#[derive(Default)]
pub(super) struct Initial {
    pub saved: Option<Checkpoint>,
    pub seed: Option<Seed>,
    pub counters: Option<Counters>,
}

fn private(dir: &Path) -> bool {
    fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && m.permissions().mode() & 0o077 == 0)
}

fn read(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit
        || !bytes
            .iter()
            .find(|b| !b.is_ascii_whitespace())
            .is_some_and(|&b| b == b'{')
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

pub(super) fn counters(path: &Path) -> Option<Counters> {
    serde_json::from_slice(&read(path, 512).ok()?).ok()
}

fn decode(bytes: &[u8], now: i64) -> Option<Checkpoint> {
    let stored: Stored = serde_json::from_slice(bytes).ok()?;
    if stored.sha256 != <[u8; 32]>::from(Sha256::digest(stored.data.as_bytes())) {
        return None;
    }
    let mut saved: Checkpoint = serde_json::from_str(&stored.data).ok()?;
    if let Some(meter) = &mut saved.meter
        && validate_stored_rows(&mut meter.rows, now, false).is_none()
    {
        tracing::warn!("discarding invalid meter series in history checkpoint");
        saved.meter = None;
    }
    if validate_stored_rows(&mut saved.dns, now, true).is_none() {
        tracing::warn!("discarding invalid DNS series in history checkpoint");
        saved.dns.clear();
        saved.baseline = None;
    }
    if saved.baseline.as_ref().is_some_and(|c| !c.valid(now)) {
        saved.baseline = None;
    }
    Some(saved)
}

pub(super) fn load(dir: &Path, meter: bool, dns: Option<&Path>, now: i64) -> Option<Initial> {
    if !private(dir) {
        return None;
    }
    let mut initial = Initial {
        counters: dns.and_then(counters),
        ..Initial::default()
    };
    // A read failure, incompatible upgrade or corrupt envelope must not
    // turn the next live poll into a replacement for the only saved window.
    match read(&dir.join(CACHE), MAX_FRAME_BYTES as u64) {
        Ok(bytes) => initial.saved = Some(decode(&bytes, now)?),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if meter {
                initial.seed = read(&dir.join(SEED), MAX_FRAME_BYTES as u64)
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<Seed>(&bytes).ok())
                    .and_then(|mut seed| {
                        validate_rows(&mut seed.rows, now, false)?;
                        (!seed.rows.is_empty()).then_some(seed)
                    });
            }
        }
        Err(_) => return None,
    }
    Some(initial)
}

fn persist(dir: &Path, state: &Checkpoint, consume_seed: bool) -> io::Result<()> {
    if !private(dir) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let directory = File::open(dir)?;
    let temp = dir.join(TEMP);
    // A previous power failure may have left an uncommitted file. Never
    // follow it or truncate a link to another file.
    if let Err(e) = fs::remove_file(&temp)
        && e.kind() != io::ErrorKind::NotFound
    {
        return Err(e);
    }
    let data = serde_json::to_string(state)?;
    let stored = Stored {
        sha256: Sha256::digest(data.as_bytes()).into(),
        data,
    };
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temp)?;
    file.write_all(&serde_json::to_vec(&stored)?)?;
    file.sync_all()?;
    fs::rename(&temp, dir.join(CACHE))?;
    directory.sync_all()?;
    if consume_seed {
        fs::remove_file(dir.join(SEED))?;
        directory.sync_all()?;
    }
    Ok(())
}

pub(super) struct Writer {
    tx: watch::Sender<Option<Arc<Checkpoint>>>,
    task: JoinHandle<()>,
}

impl Writer {
    pub fn new(dir: PathBuf, seed: Option<[String; 3]>) -> Self {
        let (tx, mut rx) = watch::channel::<Option<Arc<Checkpoint>>>(None);
        let task = tokio::spawn(async move {
            let mut seed = seed;
            let mut failed = false;
            while rx.changed().await.is_ok() {
                let Some(state) = rx.borrow_and_update().clone() else {
                    continue;
                };
                let consume = seed.as_ref().is_some_and(|targets| {
                    state
                        .meter
                        .as_ref()
                        .is_some_and(|m| m.binding.targets == *targets)
                });
                let path = dir.clone();
                let result = spawn_blocking(move || persist(&path, &state, consume)).await;
                let success = matches!(result, Ok(Ok(())));
                if success {
                    seed = None;
                    if failed {
                        tracing::info!("history checkpoint writes recovered");
                    }
                } else if !failed {
                    tracing::warn!("history checkpoint write failed; restart recovery is degraded");
                }
                failed = !success;
            }
        });
        Self { tx, task }
    }

    pub fn submit(&self, state: Checkpoint) {
        self.tx.send_replace(Some(Arc::new(state)));
    }

    pub async fn finish(self) {
        drop(self.tx);
        let _ = self.task.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_clock_step_at_boot_does_not_discard_yesterdays_confirmed_minutes() {
        // The layout is the deployed, policy-bound checkpoint, not a serialization
        // of today's types. A schema change needs an explicit compatibility path.
        let now = 1_800_000_000_000_i64;
        let first = [now - 83_000_000, 180, 400, 50];
        let tail = [now + 5_000, 185, 415, 51];
        let dns = [now - 60_000, 10, 4, 3];
        let data = json!({
            "publisher": vec![1; 32],
            "audience": {"Granted": vec![2; 32]},
            "board": "home-projection-v1-0123456789abcdef0123456789abcdef",
            "epoch": "boot-a",
            "meter": {
                "binding": {"instance":"meter", "devices":["left","right"], "targets":["grid","pv","return"]},
                "rows": [first, tail]
            },
            "dns_source": vec![3; 32],
            "dns": [dns],
            "baseline": null
        }).to_string();
        let digest: [u8; 32] = Sha256::digest(data.as_bytes()).into();
        let bytes = serde_json::to_vec(&json!({"sha256":digest,"data":data})).unwrap();
        let saved = decode(&bytes, now).expect("retain the compatible checkpoint");
        assert_eq!(saved.meter.unwrap().rows, Rows::from([first, tail]));
        assert_eq!(saved.dns, Rows::from([dns]));
    }
}
