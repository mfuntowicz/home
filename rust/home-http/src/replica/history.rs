//! A negotiated, publish-only WSS extension. Nothing here is an IPC request,
//! a replication cursor, a heartbeat, or a source of current device state.
use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};

use axum::http::{HeaderMap, HeaderValue};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::Replica;
use super::meter::{MAX_WH, MeterHistory};
use crate::oidc::OidcConfig;
use crate::replication::MAX_FRAME_BYTES;
use crate::space::ShellyGridChannel;

mod connector;
mod storage;
pub(crate) use connector::Recorder;

const HEADER: &str = "x-home-history";
pub(crate) const DNS_HEADER: &str = "x-home-dns-history";
const GRID_HEADER: &str = "x-home-shelly-grid-channel";
pub(crate) const AUDIENCE_HEADER: &str = "x-home-history-audience";
pub(crate) const PREFIX: &[u8] = b"history:1\n";
pub(crate) const MINUTE: i64 = 60_000;
pub(crate) const DAY: i64 = 1440 * MINUTE;
pub(crate) const METER_WINDOW: i64 = DAY + 2 * MINUTE;
const MAX_SAFE: i64 = 9_007_199_254_740_991;
// UTC ms, then either import/solar/export Wh or queries/served/blocked.
type Row = [i64; 4];
pub(super) type Rows = VecDeque<Row>;

// Equality tags only. Never use a tag to grant access or resume a stream.
fn fingerprint<'a>(domain: &[u8], fields: impl IntoIterator<Item = &'a str>) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(domain);
    for field in fields {
        digest.update((field.len() as u64).to_be_bytes());
        digest.update(field.as_bytes());
    }
    digest.finalize().into()
}

pub(crate) struct Subscription {
    options: Options,
    audience: [u8; 32],
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Options {
    pub grid: Option<ShellyGridChannel>,
    pub dns: bool,
}

impl Options {
    pub fn enabled(self) -> bool {
        self.grid.is_some() || self.dns
    }

    pub fn advertise(self, headers: &mut HeaderMap) {
        if self.enabled() {
            headers.insert(HEADER, HeaderValue::from_static("1"));
            if let Some(grid) = self.grid {
                headers.insert(GRID_HEADER, HeaderValue::from_static(grid.as_str()));
            }
            if self.dns {
                headers.insert(DNS_HEADER, HeaderValue::from_static("1"));
            }
        }
    }

    pub fn offer(self, headers: &mut HeaderMap) {
        self.advertise(headers);
        if self.enabled() {
            headers.insert(AUDIENCE_HEADER, HeaderValue::from_static("1"));
        }
    }

    // A pre-upgrade connector cannot bind stored rows to the viewer policy.
    pub fn accept_offer(self, headers: &HeaderMap) -> Self {
        let mut versions = headers.get_all(AUDIENCE_HEADER).iter();
        if !versions.next().is_some_and(|v| v == "1") || versions.next().is_some() {
            return Self::default();
        }
        self.negotiated(headers)
    }

    fn negotiated(self, headers: &HeaderMap) -> Self {
        let accepts = |name: &'static str, expected: &str| {
            let mut values = headers.get_all(name).iter();
            values.next().is_some_and(|v| v == expected) && values.next().is_none()
        };
        if !accepts(HEADER, "1") {
            return Self::default();
        }
        Self {
            grid: self.grid.filter(|g| accepts(GRID_HEADER, g.as_str())),
            dns: self.dns && accepts(DNS_HEADER, "1"),
        }
    }

    // The Space, not the board, knows which signed-in viewers can read the
    // charts. Preserve the first mapping for an issuer/subject, like is_allowed.
    pub fn audience_header(self, oidc: &OidcConfig) -> HeaderValue {
        let mut viewers = BTreeMap::new();
        for allowed in &oidc.allowed_identities {
            viewers
                .entry((allowed.issuer.as_str(), allowed.subject.as_str()))
                .or_insert(allowed.principal_id.as_str());
        }
        let fields = [
            oidc.issuer.as_str(),
            oidc.client_id.as_str(),
            self.grid.map_or("-", ShellyGridChannel::as_str),
            if self.dns { "1" } else { "0" },
        ];
        let policy = fields.into_iter().chain(
            viewers
                .into_iter()
                .flat_map(|((issuer, subject), principal)| [issuer, subject, principal]),
        );
        let tag = fingerprint(b"home-history-audience-v1", policy);
        let mut value = HeaderValue::from_str(&URL_SAFE_NO_PAD.encode(tag)).expect("base64url");
        value.set_sensitive(true);
        value
    }

    pub fn subscription(self, headers: &HeaderMap) -> Option<Subscription> {
        let options = self.negotiated(headers);
        let mut tags = headers.get_all(AUDIENCE_HEADER).iter();
        let tag = tags.next()?;
        if !options.enabled() || tags.next().is_some() || tag.len() != 43 {
            return None;
        }
        let mut audience = [0; 32];
        URL_SAFE_NO_PAD
            .decode_slice(tag.as_bytes(), &mut audience)
            .ok()?;
        Some(Subscription { options, audience })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Batch<'a> {
    board: Cow<'a, str>,
    epoch: Cow<'a, str>,
    revision: Cow<'a, str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    meter: Option<Cow<'a, MeterHistory>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dns: Option<Cow<'a, Rows>>,
}

impl Batch<'static> {
    pub fn decode(bytes: &[u8], now: i64) -> Option<Self> {
        if bytes.len() > MAX_FRAME_BYTES || !bytes.starts_with(b"{") {
            return None;
        }
        let mut batch: Self = serde_json::from_slice(bytes).ok()?;
        // Validate independently before taking the replica locks. Keep even
        // an invalid series' binding and presence for the envelope-wide gate.
        if let Some(meter) = &mut batch.meter {
            prepare_replay(&mut meter.to_mut().rows, now, false);
        }
        if let Some(rows) = &mut batch.dns {
            prepare_replay(rows.to_mut(), now, true);
        }
        Some(batch)
    }
}

fn valid_counts([_, queries, served, blocked]: Row) -> bool {
    (0..=MAX_SAFE).contains(&queries)
        && (0..=queries).contains(&served)
        && (0..=queries - served).contains(&blocked)
}

fn trim(rows: &mut Rows, now: i64, window: i64) {
    while rows.front().is_some_and(|r| r[0] < now - window) {
        rows.pop_front();
    }
}

fn validate_rows(rows: &mut Rows, now: i64, dns: bool) -> Option<()> {
    // Unlike a private checkpoint, a first-install seed must be current.
    if rows.back().is_some_and(|row| row[0] > now) {
        return None;
    }
    validate_stored_rows(rows, now, dns)
}

// Peer data is never kept for future use. The private recorder can send
// the withheld suffix again once its clock catches up.
fn prepare_replay(rows: &mut Rows, now: i64, dns: bool) {
    if validate_stored_rows(rows, now, dns).is_none() {
        rows.clear();
    } else {
        trim_future(rows, now);
    }
}

fn trim_future(rows: &mut Rows, now: i64) {
    while rows.back().is_some_and(|row| row[0] > now) {
        rows.pop_back();
    }
}

fn validate_stored_rows(rows: &mut Rows, now: i64, dns: bool) -> Option<()> {
    let window = if dns { DAY } else { METER_WINDOW };
    if rows.len() > (window / MINUTE + 1) as usize {
        return None;
    }
    let mut previous = -1;
    for &row in rows.iter() {
        let at = row[0];
        if !(0..=MAX_SAFE).contains(&at) || at / MINUTE <= previous {
            return None;
        }
        if dns {
            if at % MINUTE != 0 || !valid_counts(row) {
                return None;
            }
        } else if row[1..].iter().any(|v| !(0..=MAX_WH).contains(v)) {
            return None;
        }
        previous = at / MINUTE;
    }
    trim(rows, now, window);
    Some(())
}

// Backfills normally prepend a contiguous prefix. Fill gaps too, but never
// replace a live meter minute. DNS publishes absolute running minute totals,
// not increments; a duplicate or older partial total must not count twice.
fn merge(current: &mut Rows, incoming: Rows, dns: bool) -> bool {
    let mut changed = false;
    for row in incoming.into_iter().rev() {
        match current.binary_search_by_key(&(row[0] / MINUTE), |r| r[0] / MINUTE) {
            Err(i) => {
                current.insert(i, row);
                changed = true;
            }
            Ok(i) if dns => {
                let old = current[i];
                if row != old
                    && valid_counts([0, row[1] - old[1], row[2] - old[2], row[3] - old[3]])
                {
                    current[i] = row;
                    changed = true;
                }
            }
            Ok(_) => {}
        }
    }
    changed
}

/// The authorization and DNS rows die with the authenticated link. Meter
/// samples live in the replica and have a stronger, inventory-based binding.
#[derive(Default)]
pub(crate) struct Remote {
    pub options: Options,
    pub hello: bool,
    dns: Rows,
}

impl Remote {
    pub fn new(options: Options) -> Self {
        Self {
            options,
            ..Self::default()
        }
    }

    pub fn greet(&mut self, same_scope: bool) {
        self.hello = true;
        if !same_scope {
            self.dns.clear();
        }
    }

    pub fn has_dns(&self) -> bool {
        self.options.dns && self.hello
    }

    pub fn dns_ready(&self) -> bool {
        !self.dns.is_empty()
    }

    pub fn dns_rows(&self, start: i64, end: i64, now: i64) -> Vec<Row> {
        let range = start.max(now - DAY)..=end.min(now);
        self.dns
            .iter()
            .filter(|row| range.contains(&row[0]))
            .copied()
            .collect()
    }

    /// True only when the browser needs a new baseline, not on normal ticks.
    pub fn restore(&mut self, replica: &mut Replica, batch: Batch<'static>, now: i64) -> bool {
        if !self.hello
            || !replica.is_ready()
            || replica.instance_id() != Some(&*batch.board)
            || replica.epoch() != batch.epoch
            || !replica
                .revision()
                .is_some_and(|r| r.as_str() == batch.revision)
            || (batch.dns.is_some() && !self.options.dns)
            || batch.meter.as_ref().is_some_and(|m| {
                self.options.grid.is_none()
                    || !replica
                        .meter
                        .as_ref()
                        .is_some_and(|current| current.binding == m.binding)
            })
        {
            return false;
        }
        let mut restored = false;
        if let (Some(meter), Some(incoming)) = (&mut replica.meter, batch.meter) {
            trim(&mut meter.rows, now, METER_WINDOW);
            restored = merge(&mut meter.rows, incoming.into_owned().rows, false);
        }
        if let Some(rows) = batch.dns {
            trim(&mut self.dns, now, DAY);
            let first = self.dns.is_empty();
            restored |= merge(&mut self.dns, rows.into_owned(), true) && first;
        }
        restored
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_or_ambiguous_offers_cannot_enable_history_publication() {
        let options = Options {
            dns: true,
            grid: None,
        };
        let mut headers = HeaderMap::new();
        options.advertise(&mut headers);
        assert!(!options.accept_offer(&headers).enabled());
        assert!(options.subscription(&headers).is_none());
        options.offer(&mut headers);
        assert!(options.accept_offer(&headers).dns);
        headers.append(AUDIENCE_HEADER, HeaderValue::from_static("1"));
        assert!(!options.accept_offer(&headers).enabled());
        headers.insert(
            AUDIENCE_HEADER,
            HeaderValue::from_str(&"!".repeat(43)).unwrap(),
        );
        assert!(options.subscription(&headers).is_none());
        let tag = HeaderValue::from_str(&URL_SAFE_NO_PAD.encode([7; 32])).unwrap();
        headers.insert(AUDIENCE_HEADER, tag.clone());
        assert_eq!(options.subscription(&headers).unwrap().audience, [7; 32]);
        headers.append(AUDIENCE_HEADER, tag);
        assert!(options.subscription(&headers).is_none());
    }
}
