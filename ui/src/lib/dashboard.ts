import { reconcileKeyed, type ReconcileReport } from "./keyed";
import type {
  ApiValue,
  Area,
  DeltaChange,
  Descriptor,
  Device,
  Observation,
  SnapshotResponse,
  SseEvent,
} from "./types";

export function apiValueEqual(a: ApiValue | undefined, b: ApiValue | undefined): boolean {
  if (a === b) {
    return true;
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((item, index) => item === b[index]);
  }
  return false;
}

export function areasEqual(a: Area, b: Area): boolean {
  return a.id === b.id && a.name === b.name && a.parent_id === b.parent_id;
}

export function devicesEqual(a: Device, b: Device): boolean {
  return (
    a.id === b.id &&
    a.instance_id === b.instance_id &&
    a.name === b.name &&
    a.area_id === b.area_id &&
    a.available === b.available
  );
}

export function descriptorsEqual(a: Descriptor, b: Descriptor): boolean {
  if (
    a.target !== b.target ||
    a.device_id !== b.device_id ||
    a.kind !== b.kind ||
    a.unit !== b.unit ||
    a.access !== b.access ||
    a.min !== b.min ||
    a.max !== b.max ||
    a.step !== b.step ||
    a.precision !== b.precision
  ) {
    return false;
  }
  const aValues = a.enum_values;
  const bValues = b.enum_values;
  if (aValues === undefined || bValues === undefined) {
    return aValues === bValues;
  }
  return (
    aValues.length === bValues.length &&
    aValues.every((value, index) => value === bValues[index])
  );
}

export function observationsEqual(a: Observation, b: Observation): boolean {
  return (
    a.target === b.target &&
    a.device_id === b.device_id &&
    apiValueEqual(a.value, b.value) &&
    a.quality === b.quality &&
    a.observed_utc_ms === b.observed_utc_ms &&
    a.revision === b.revision &&
    apiValueEqual(a.desired, b.desired) &&
    a.pending_command_id === b.pending_command_id
  );
}

export interface SnapshotApplyReport {
  areas: ReconcileReport;
  devices: ReconcileReport;
  descriptors: ReconcileReport;
  observations: ReconcileReport;
}

export interface ProjectionChangeReport {
  observations: string[];
  devices: string[];
}

export interface ProjectionMaps {
  areas?: Map<string, Area>;
  devices?: Map<string, Device>;
  descriptors?: Map<string, Descriptor>;
  observations?: Map<string, Observation>;
}

/**
 * Keyed in-memory projection of the browser snapshot. The UI constructs the
 * maps with SvelteMap for fine-grained reactivity; tests use plain Maps.
 */
export class DashboardProjection {
  readonly areas: Map<string, Area>;
  readonly devices: Map<string, Device>;
  readonly descriptors: Map<string, Descriptor>;
  readonly observations: Map<string, Observation>;
  epoch = "";
  revision = "0";

  constructor(maps: ProjectionMaps = {}) {
    this.areas = maps.areas ?? new Map<string, Area>();
    this.devices = maps.devices ?? new Map<string, Device>();
    this.descriptors = maps.descriptors ?? new Map<string, Descriptor>();
    this.observations = maps.observations ?? new Map<string, Observation>();
  }

  applySnapshot(snapshot: SnapshotResponse): SnapshotApplyReport {
    this.epoch = snapshot.epoch;
    this.revision = snapshot.revision;
    const areas = reconcileKeyed(
      this.areas,
      snapshot.areas.map((area) => [area.id, area] as const),
      areasEqual,
    );
    const devices = reconcileKeyed(
      this.devices,
      snapshot.devices.map((device) => [device.id, device] as const),
      devicesEqual,
    );
    const descriptors = reconcileKeyed(
      this.descriptors,
      snapshot.descriptors.map((descriptor) => [descriptor.target, descriptor] as const),
      descriptorsEqual,
    );
    const observations = reconcileKeyed(
      this.observations,
      snapshot.observations.map(
        (observation) => [observation.target, observation] as const,
      ),
      observationsEqual,
    );
    return { areas, devices, descriptors, observations };
  }

  applyChange(change: DeltaChange): ProjectionChangeReport {
    if (change.type === "observation") {
      const previous = this.observations.get(change.target);
      // Replayed events can precede the snapshot. Only per-target revisions
      // are comparable; the aggregate stream revision may legitimately drop.
      if (previous !== undefined && BigInt(change.revision) < BigInt(previous.revision)) {
        return { observations: [], devices: [] };
      }
      const next: Observation = {
        target: change.target,
        device_id: change.device_id,
        value: change.value,
        quality: change.quality,
        observed_utc_ms: change.observed_utc_ms,
        revision: change.revision,
      };
      if (change.desired !== undefined) {
        next.desired = change.desired;
      }
      if (change.pending_command_id !== undefined) {
        next.pending_command_id = change.pending_command_id;
      }
      if (previous === undefined || !observationsEqual(previous, next)) {
        this.observations.set(change.target, next);
        return { observations: [change.target], devices: [] };
      }
      return { observations: [], devices: [] };
    }
    const device = this.devices.get(change.device_id);
    if (device === undefined || device.available === change.available) {
      return { observations: [], devices: [] };
    }
    this.devices.set(change.device_id, { ...device, available: change.available });
    return { observations: [], devices: [change.device_id] };
  }

  applyEvent(event: SseEvent): ProjectionChangeReport {
    const report: ProjectionChangeReport = { observations: [], devices: [] };
    if (event.type === "delta") {
      for (const change of event.changes) {
        const changeReport = this.applyChange(change);
        report.observations.push(...changeReport.observations);
        report.devices.push(...changeReport.devices);
      }
    } else if (event.type === "availability") {
      const changeReport = this.applyChange({
        type: "availability",
        device_id: event.device_id,
        available: event.available,
      });
      report.devices.push(...changeReport.devices);
    }
    return report;
  }

  deviceForTarget(target: string): Device | undefined {
    const deviceId =
      this.descriptors.get(target)?.device_id ?? this.observations.get(target)?.device_id;
    return deviceId === undefined ? undefined : this.devices.get(deviceId);
  }

  descriptorsForDevice(deviceId: string): Descriptor[] {
    const result: Descriptor[] = [];
    for (const descriptor of this.descriptors.values()) {
      if (descriptor.device_id === deviceId) {
        result.push(descriptor);
      }
    }
    return result;
  }
}

export type StreamPhase = "idle" | "connecting" | "live" | "stale" | "stopped";

export interface CommandGate {
  stale: boolean;
  phase: StreamPhase;
}

export interface ControlAvailability {
  enabled: boolean;
  reason: string | null;
}

export function readOnlyReason(
  descriptor: Descriptor,
  device: Device | undefined,
  gate: CommandGate,
  pendingBlocking: boolean,
): string | null {
  if (gate.stale) {
    return "View-only while the snapshot is stale";
  }
  if (gate.phase !== "live") {
    return "Waiting for the live event stream";
  }
  if (device !== undefined && !device.available) {
    return "Device is unavailable";
  }
  if (descriptor.access === "read") {
    return "Capability is read-only";
  }
  if (pendingBlocking) {
    return "A command is already pending for this target";
  }
  return null;
}

export function controlAvailability(
  descriptor: Descriptor,
  device: Device | undefined,
  gate: CommandGate,
  pendingBlocking: boolean,
): ControlAvailability {
  const reason = readOnlyReason(descriptor, device, gate, pendingBlocking);
  return { enabled: reason === null, reason };
}

export function formatUtcTimestamp(utcMs: number): string {
  const date = new Date(utcMs);
  if (Number.isNaN(date.getTime())) {
    return "unknown time";
  }
  return `${date.toISOString().slice(0, 19).replace("T", " ")} UTC`;
}
