//! Build only the model's allowlisted, byte-bounded facts. The ephemeral
//! handle map is separate and never serialized into the prompt.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;

use serde::Serialize;

use super::{Binding, Replica, SpaceInner, SpaceSession, TypedValue, wire};
use crate::ipc_client::{Descriptor, Device};
use crate::replica::history::{DAY, MINUTE, Remote};
use crate::space::ControlState;

const MAX_CONTEXT: usize = 8192;
const MAX_FACTS: usize = 64;
const MAX_LABEL: usize = 128;
const MAX_SAFE: i64 = 9_007_199_254_740_991;

pub(super) fn section(kind: &str) -> &'static str {
    match kind {
        "brightness" | "power" | "color_temperature" => "lights",
        "climate_mode" | "target_temperature" | "fan_mode" | "temperature" | "humidity" => {
            "climate"
        }
        "wan_status" | "device_status" | "client_count" | "port_state" | "link_speed" => "network",
        _ => "overview",
    }
}

// A projected text value or unit is not automatically suitable as a model
// fact. In particular, never pass arbitrary symbols, event text or raw IDs.
pub(super) fn valid_value(field: &Descriptor, value: &TypedValue) -> bool {
    use TypedValue::{Bool, Int, Str};
    let kind = field.kind.as_str();
    match (kind, field.unit.as_str(), value) {
        ("power" | "motion" | "contact", "boolean" | "none", Bool(_))
        | ("brightness" | "humidity" | "battery" | "cover_position", "percent", Int(0..=100))
        | ("color_temperature", "mired", Int(153..=500))
        | ("temperature", "tenths_c", Int(-400..=1250))
        | ("illuminance", "lux", Int(0..=100_000))
        | ("power_flow", "W", Int(-100_000..=100_000))
        | ("power_draw", "W", Int(0..=100_000))
        | ("energy" | "energy_returned", "Wh", Int(0..=1_000_000_000_000))
        | ("client_count", "count", Int(0..=MAX_SAFE))
        | ("link_speed", "Mbps", Int(0..=MAX_SAFE))
        | ("remaining_time", "seconds", Int(0..=31_536_000)) => true,
        ("target_temperature", "tenths_c", Int(n @ 50..=350)) => n % 5 == 0,
        (_, "symbol", Str(s)) => matches!(
            (kind, s.as_str()),
            (
                "climate_mode",
                "off" | "heat" | "cool" | "auto" | "dry" | "fan"
            ) | ("fan_mode", "auto" | "low" | "medium" | "high")
                | ("wan_status", "up" | "down" | "degraded" | "unknown")
                | (
                    "device_status",
                    "online" | "offline" | "degraded" | "pending" | "upgrading" | "unknown"
                )
                | ("port_state", "up" | "down" | "disabled" | "unknown")
                | (
                    "machine_state",
                    "off" | "ready" | "delayed" | "running" | "paused" | "finished" | "error"
                )
        ),
        _ => false,
    }
}

// Index borrowed IDs by byte length so each label probes only lengths present
// in the projection, regardless of how many devices share those lengths.
type InventoryIds<'a> = HashMap<usize, HashSet<&'a str>>;

// Match the whole ID, not just whitespace-delimited tokens. Short IDs can
// also be ordinary words: an ID of "hall" must not suppress "hallway".
fn contains_id(text: &str, ids: &InventoryIds<'_>) -> bool {
    text.char_indices().any(|(start, _)| {
        !text[..start].ends_with(char::is_alphanumeric)
            && ids.iter().any(|(&len, candidates)| {
                text[start..]
                    .split_at_checked(len)
                    .is_some_and(|(id, rest)| {
                        !rest.starts_with(char::is_alphanumeric) && candidates.contains(id)
                    })
            })
    })
}

fn raw_identifier(text: &str) -> bool {
    // Opaque public IDs (including UUIDs) and unseparated MAC addresses.
    if text
        .split(|c: char| !c.is_ascii_hexdigit() && c != '-')
        .any(|token| token.len() >= 24 || token.split('-').any(|part| part.len() == 12))
    {
        return true;
    }
    if text.as_bytes().windows(17).any(|mac| {
        matches!(mac[2], b':' | b'-')
            && mac.iter().enumerate().all(|(i, b)| {
                if i % 3 == 2 {
                    *b == mac[2]
                } else {
                    b.is_ascii_hexdigit()
                }
            })
    }) {
        return true;
    }
    // Separate address literals from surrounding punctuation, ports and
    // interface scopes without interpreting arbitrary label text as a URL.
    (text.contains('.')
        && text
            .split(|c: char| !c.is_ascii_digit() && c != '.')
            .any(|s| s.trim_matches('.').parse::<Ipv4Addr>().is_ok()))
        || (text.contains(':')
            && text
                .split(|c: char| !c.is_ascii_hexdigit() && c != ':')
                .any(|s| {
                    s.parse::<Ipv6Addr>().is_ok() || s.trim_matches(':').parse::<Ipv6Addr>().is_ok()
                }))
}

fn label<'a>(
    replica: &'a Replica,
    device: &'a Device,
    ids: &InventoryIds<'_>,
) -> Option<Cow<'a, str>> {
    let safe = |text: &str| {
        text.len() <= MAX_LABEL
            && !text.contains(['<', '>', '\n'])
            && wire::valid_question(text)
            && !contains_id(text, ids)
            && !raw_identifier(text)
    };
    if !safe(&device.name) {
        return None;
    }
    if let Some(area) = device.area_id.as_deref().and_then(|id| replica.area(id))
        && safe(&area.name)
        && !device.name.contains(&area.name)
        && device.name.len() + area.name.len() + 4 <= MAX_LABEL
    {
        return Some(Cow::Owned(format!("{} · {}", area.name, device.name)));
    }
    Some(Cow::Borrowed(&device.name))
}

#[derive(Serialize)]
struct Fact<'a> {
    name: &'a str,
    kind: &'a str,
    unit: &'a str,
    value: &'a TypedValue,
    quality: &'a str,
}

struct Facts {
    bytes: Vec<u8>,
    count: usize,
    targets: HashMap<String, Binding>,
}

impl Facts {
    fn push(&mut self, fact: Fact<'_>, binding: Option<Binding>) -> bool {
        #[derive(Serialize)]
        struct Entry<'a> {
            target: &'a str,
            #[serde(flatten)]
            fact: Fact<'a>,
            writable: bool,
        }
        let handle = format!("t{}", self.count);
        let before = self.bytes.len();
        if self.count > 0 {
            self.bytes.push(b',');
        }
        let entry = Entry {
            target: &handle,
            fact,
            writable: binding.is_some(),
        };
        serde_json::to_writer(&mut self.bytes, &entry).expect("bounded scalar fact");
        if self.bytes.len() + 2 > MAX_CONTEXT {
            self.bytes.truncate(before);
            return false;
        }
        if let Some(binding) = binding {
            self.targets.insert(handle, binding);
        }
        self.count += 1;
        self.count < MAX_FACTS
    }

    fn aggregate(&mut self, name: &str, kind: &str, unit: &str, value: i64, quality: &str) {
        self.push(
            Fact {
                name,
                kind,
                unit,
                value: &TypedValue::Int(value),
                quality,
            },
            None,
        );
    }

    fn dns(&mut self, history: &Remote, now: i64) {
        if !history.has_dns() || !history.dns_ready() {
            return;
        }
        // Match the history chart's rolling UTC minutes, including the
        // current partial minute at most once. Missing minutes are not zeros.
        let start = now / MINUTE * MINUTE - DAY + MINUTE;
        let rows = history.dns_rows(start, now, now);
        let Some(last) = rows.last() else { return };
        let quality = if now - last[0] >= 3 * MINUTE {
            "stale"
        } else {
            "confirmed"
        };
        let name = format!("DNS ({} of 1440 minutes reported)", rows.len());
        for (i, kind) in ["dns_queries", "dns_served", "dns_blocked"]
            .iter()
            .enumerate()
        {
            let total = rows
                .iter()
                .try_fold(0i64, |sum, row| sum.checked_add(row[i + 1]));
            if let Some(value) = total.filter(|&n| n <= MAX_SAFE) {
                self.aggregate(&name, kind, "count", value, quality);
            }
        }
    }

    fn meter(&mut self, replica: &Replica, history: &Remote, now: i64) {
        if !history.hello || !replica.has_meter() {
            return;
        }
        if let Some([mains, solar]) = replica.meter_power()
            && mains.quality == "confirmed"
            && solar.quality == "confirmed"
            && mains.observed_utc_ms == solar.observed_utc_ms
            && (now - MINUTE..=now).contains(&mains.observed_utc_ms)
            && let TypedValue::Int(grid @ -100_000..=100_000) = mains.value
            && let TypedValue::Int(pv @ -100_000..=100_000) = solar.value
        {
            self.aggregate(
                "Grid (positive import, negative export)",
                "power_flow",
                "W",
                grid,
                "confirmed",
            );
            self.aggregate(
                "Solar generation",
                "power_flow",
                "W",
                pv.max(0),
                "confirmed",
            );
            let load = grid + pv.max(0);
            if load >= 0 {
                self.aggregate("Home net load", "power_draw", "W", load, "confirmed");
            }
        }
        if let Some((coverage, totals, latest)) = replica.meter_totals(now) {
            let quality = if now - latest > 5 * MINUTE {
                "stale"
            } else {
                "confirmed"
            };
            let labels = ["Grid import", "Solar generation", "Grid export"];
            for (label, value) in labels.into_iter().zip(totals) {
                let name = format!("{label} ({} seconds covered in last 24 h)", coverage / 1000);
                self.aggregate(&name, "energy", "Wh", value, quality);
            }
        }
    }
}

pub(super) fn build(
    inner: &SpaceInner,
    replica: &Replica,
    control: &ControlState,
    history: &Remote,
    session: &SpaceSession,
    view: &str,
    now: u64,
) -> (String, HashMap<String, Binding>) {
    let mut facts = Facts {
        bytes: format!(r#"{{"view":"{view}","facts":["#).into_bytes(),
        count: 0,
        targets: HashMap::new(),
    };
    if let Ok(timestamp) = i64::try_from(now) {
        facts.dns(history, timestamp);
        facts.meter(replica, history, timestamp);
    }
    // Include unobserved targets and devices without descriptors, too.
    let mut ids = InventoryIds::new();
    for id in replica.inventory_ids().filter(|id| id.len() <= MAX_LABEL) {
        ids.entry(id.len()).or_default().insert(id);
    }
    let targets = inner.remote_targets.lock().expect("targets lock");
    let enabled = inner.remote_control_enabled.load(Ordering::SeqCst) && !control.grants.is_empty();
    // A power switch alone is not evidence that a device is a lamp.
    let mut lights = HashMap::new();
    if enabled {
        for field in targets.keys().filter_map(|id| replica.descriptor(id)) {
            if field.kind == "power" {
                lights.insert(field.device_id.as_str(), false);
            }
        }
    }
    if !lights.is_empty() {
        for field in replica.descriptors() {
            if matches!(
                (field.kind.as_str(), field.unit.as_str()),
                ("brightness", "percent") | ("color_temperature", "mired") | ("rgb", "rgb")
            ) && let Some(light) = lights.get_mut(field.device_id.as_str())
            {
                *light = true;
            }
        }
    }
    // Prefer the visible section without cloning an entire inventory (or
    // excluding a question about another section on a small installation).
    let visible = |field: &&Descriptor| section(&field.kind) == view;
    let fields = replica
        .descriptors()
        .filter(visible)
        .chain(replica.descriptors().filter(|field| !visible(field)));
    for field in fields {
        let Some(row) = replica.observation(&field.target) else {
            continue;
        };
        let Some(device) = replica.device(&field.device_id) else {
            continue;
        };
        if !valid_value(field, &row.value) {
            continue;
        }
        let Some(name) = label(replica, device, &ids) else {
            continue;
        };
        let binding = if enabled
            && device.available
            && let Some(policy) = targets.get(&field.target)
        {
            Binding::capture(
                field,
                row,
                policy,
                control,
                &session.identity.principal_id,
                now,
                lights.get(field.device_id.as_str()) == Some(&true),
            )
        } else {
            None
        };
        let fact = Fact {
            name: &name,
            kind: &field.kind,
            unit: &field.unit,
            value: &row.value,
            quality: if device.available {
                &row.quality
            } else {
                "unavailable"
            },
        };
        if !facts.push(fact, binding) {
            break;
        }
    }
    facts.bytes.extend_from_slice(b"]}");
    (
        String::from_utf8(facts.bytes).expect("JSON is UTF-8"),
        facts.targets,
    )
}
