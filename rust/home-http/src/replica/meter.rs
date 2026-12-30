//! The connector and Space share one strict meter binding and sampling rule.
use serde::{Deserialize, Serialize};

use super::Replica;
use super::history::{METER_WINDOW, MINUTE, Rows};
use crate::ipc_client::{Device, HistoryRow, TypedValue};

pub(super) const MAX_WH: i64 = 1_000_000_000_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    instance: String,
    devices: [String; 2],
    pub(super) targets: [String; 3],
}

fn unique<T>(mut values: impl Iterator<Item = T>) -> Option<T> {
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

impl Binding {
    fn resolve(replica: &Replica, grid: usize) -> Option<Self> {
        let device = |name| unique(replica.devices.values().filter(|d| d.name == name));
        let pair = [
            device("Shelly Pro EM channel 0")?,
            device("Shelly Pro EM channel 1")?,
        ];
        let [mains, solar] = [pair[grid], pair[1 - grid]];
        if mains.instance_id.is_empty() || mains.instance_id != solar.instance_id {
            return None;
        }
        let field = |device: &Device, kind: &str, unit: &str| {
            let descriptor = unique(
                replica
                    .descriptors
                    .values()
                    .filter(|d| d.device_id == device.id && d.kind == kind),
            )?;
            (descriptor.access == "read" && descriptor.unit == unit).then_some(&descriptor.target)
        };
        field(mains, "power_flow", "W")?;
        field(solar, "power_flow", "W")?;
        Some(Self {
            instance: mains.instance_id.clone(),
            devices: [mains.id.clone(), solar.id.clone()],
            targets: [
                field(mains, "energy", "Wh")?.clone(),
                field(solar, "energy", "Wh")?.clone(),
                field(mains, "energy_returned", "Wh")?.clone(),
            ],
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MeterHistory {
    pub(super) binding: Binding,
    pub(super) rows: Rows,
}

impl Replica {
    /// A snapshot replaces the binding atomically. A reconnect can keep the
    /// series only within the same epoch and for exactly the same registers.
    pub(crate) fn bind_meter(&mut self, grid: usize) {
        let Some(binding) = Binding::resolve(self, grid) else {
            self.meter = None;
            return;
        };
        if self.meter.as_ref().is_none_or(|m| m.binding != binding) {
            self.meter = Some(MeterHistory {
                binding,
                rows: Rows::new(),
            });
        }
    }

    pub(crate) fn has_meter(&self) -> bool {
        self.meter.is_some()
    }

    pub(crate) fn meter_window_ready(&self) -> bool {
        self.meter.as_ref().is_some_and(|meter| {
            let mut rows = meter.rows.iter().rev();
            matches!((rows.next(), rows.next()), (Some(current), Some(previous))
                if current[0] - previous[0] <= 5 * MINUTE)
        })
    }

    pub(crate) fn record_meter(&mut self, now: i64) -> bool {
        let Some(meter) = &mut self.meter else {
            return false;
        };
        if meter
            .binding
            .devices
            .iter()
            .any(|id| !self.devices[id].available)
        {
            return false;
        }
        let samples = &mut meter.rows;
        let mut sample = [0; 4];
        for (i, target) in meter.binding.targets.iter().enumerate() {
            let Some(row) = self.observations.get(target) else {
                return false;
            };
            if i == 0 {
                sample[0] = row.observed_utc_ms;
                if !(0.max(now - 5 * MINUTE)..=now).contains(&sample[0])
                    || samples
                        .back()
                        .is_some_and(|last| last[0] / MINUTE >= sample[0] / MINUTE)
                {
                    return false;
                }
            }
            // One Shelly poll may arrive as six independent deltas. Only
            // retain the first complete, confirmed triple of each UTC minute.
            if row.quality != "confirmed" || row.observed_utc_ms != sample[0] {
                return false;
            }
            let TypedValue::Int(value @ 0..=MAX_WH) = row.value else {
                return false;
            };
            sample[i + 1] = value;
        }
        while samples.front().is_some_and(|s| s[0] < now - METER_WINDOW) {
            samples.pop_front();
        }
        samples.push_back(sample);
        true
    }

    pub(crate) fn meter_rows(
        &self,
        target: &str,
        start: i64,
        end: i64,
        now: i64,
    ) -> Option<Vec<HistoryRow>> {
        let meter = self.meter.as_ref()?;
        let index = meter.binding.targets.iter().position(|id| id == target)?;
        let start = start.max(now - METER_WINDOW);
        let end = end.min(now);
        Some(
            meter
                .rows
                .iter()
                .filter(|s| (start..=end).contains(&s[0]))
                .map(|s| HistoryRow {
                    ts_utc_ms: s[0] as u64,
                    value: TypedValue::Int(s[index + 1]),
                    quality: "confirmed".into(),
                })
                .collect(),
        )
    }
}
