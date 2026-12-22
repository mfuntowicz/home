import { describe, expect, test } from "bun:test";
import { SvelteMap } from "svelte/reactivity";
import {
  apiValueEqual,
  DashboardProjection,
  formatUtcTimestamp,
} from "../src/lib/dashboard";
import { reconcileKeyed } from "../src/lib/keyed";
import type { SnapshotResponse } from "../src/lib/types";
import { validateDeltaChange, validateDescriptor, validateObservation } from "../src/lib/validate";

const DEVICE_ID = "0123456789abcdef0123456789abcdef";
const BRIGHTNESS = "fedcba9876543210fedcba9876543210";

function sampleSnapshot(revision = "34", value = 60): SnapshotResponse {
  return {
    epoch: "boot-6dd9",
    revision,
    areas: [{ id: "living-room", name: "Living room" }],
    devices: [
      {
        id: DEVICE_ID,
        instance_id: "hue-bridge-1",
        name: "Living room lamp",
        area_id: "living-room",
        available: true,
      },
    ],
    descriptors: [
      {
        target: BRIGHTNESS,
        device_id: DEVICE_ID,
        kind: "brightness",
        unit: "percent",
        access: "read_write",
        min: 0,
        max: 100,
        step: 1,
        precision: 0,
      },
    ],
    observations: [
      {
        target: BRIGHTNESS,
        device_id: DEVICE_ID,
        value,
        quality: "confirmed",
        observed_utc_ms: 1766352000000,
        revision,
        desired: value,
      },
    ],
  };
}

describe("keyed reactive map reconciliation", () => {
  test("replaces only changed values and removes missing keys", () => {
    const a = { id: "a", value: 1 };
    const b = { id: "b", value: 1 };
    const removed = { id: "removed", value: 1 };
    const added = { id: "added", value: 1 };
    const changed = { id: "b", value: 2 };
    const map = new Map<string, { id: string; value: number }>([
      ["a", a],
      ["b", b],
      ["removed", removed],
    ]);
    const setCalls: string[] = [];
    const originalSet = map.set.bind(map);
    map.set = (key, value) => {
      setCalls.push(key);
      return originalSet(key, value);
    };
    const report = reconcileKeyed(
      map,
      [
        ["a", a],
        ["b", changed],
        ["added", added],
      ],
      (previous, next) => previous.id === next.id && previous.value === next.value,
    );
    expect(report.changed).toEqual(["b", "added"]);
    expect(report.removed).toEqual(["removed"]);
    expect(report.unchanged).toBe(1);
    expect(map.get("a")).toBe(a);
    expect(map.get("b")).toBe(changed);
    expect(map.get("added")).toBe(added);
    expect(map.has("removed")).toBe(false);
    expect(setCalls).toEqual(["b", "added"]);
  });

  test("works with SvelteMap used by the UI projection", () => {
    const first = { id: "one", value: 1 };
    const second = { id: "two", value: 1 };
    const map = new SvelteMap<string, { id: string; value: number }>([
      ["one", first],
      ["two", second],
    ]);
    const report = reconcileKeyed(
      map,
      [
        ["one", first],
        ["two", { id: "two", value: 1 }],
      ],
      (previous, next) => previous.id === next.id && previous.value === next.value,
    );
    expect(report.changed).toEqual([]);
    expect(report.unchanged).toBe(2);
    expect(map.get("one")).toBe(first);
    expect(map.get("two")).toBe(second);
  });
});

describe("dashboard projection", () => {
  test("keeps identity for unchanged snapshot entries and replaces changed ones", () => {
    const projection = new DashboardProjection();
    const initialReport = projection.applySnapshot(sampleSnapshot());
    expect(initialReport.observations.changed).toHaveLength(1);
    const device = projection.devices.get(DEVICE_ID);
    const descriptor = projection.descriptors.get(BRIGHTNESS);
    const area = projection.areas.get("living-room");
    const observation = projection.observations.get(BRIGHTNESS);

    const sameReport = projection.applySnapshot(sampleSnapshot());
    expect(sameReport.areas.changed).toEqual([]);
    expect(sameReport.devices.changed).toEqual([]);
    expect(sameReport.descriptors.changed).toEqual([]);
    expect(sameReport.observations.changed).toEqual([]);
    expect(projection.devices.get(DEVICE_ID)).toBe(device);
    expect(projection.descriptors.get(BRIGHTNESS)).toBe(descriptor);
    expect(projection.areas.get("living-room")).toBe(area);
    expect(projection.observations.get(BRIGHTNESS)).toBe(observation);

    const changedReport = projection.applySnapshot(sampleSnapshot("35", 75));
    expect(changedReport.areas.changed).toEqual([]);
    expect(changedReport.devices.changed).toEqual([]);
    expect(changedReport.descriptors.changed).toEqual([]);
    expect(changedReport.observations.changed).toEqual([BRIGHTNESS]);
    expect(projection.devices.get(DEVICE_ID)).toBe(device);
    expect(projection.descriptors.get(BRIGHTNESS)).toBe(descriptor);
    expect(projection.observations.get(BRIGHTNESS)?.value).toBe(75);
    expect(projection.revision).toBe("35");
  });

  test("replaying a pre-snapshot observation cannot overwrite a newer target revision", () => {
    const projection = new DashboardProjection();
    const latest = sampleSnapshot("10", 75);
    projection.applySnapshot(latest);
    projection.applyEvent({
      type: "delta", event_id: "evt-21", epoch: latest.epoch, revision: "90",
      changes: [{ type: "observation", ...sampleSnapshot("9", 10).observations[0]! }],
    });
    expect(projection.observations.get(BRIGHTNESS)).toEqual(latest.observations[0]!);
  });

  test("applies delta and availability events to the keyed maps", () => {
    const projection = new DashboardProjection();
    projection.applySnapshot(sampleSnapshot());
    const device = projection.devices.get(DEVICE_ID);
    const observation = projection.observations.get(BRIGHTNESS);
    const report = projection.applyEvent({
      type: "delta",
      event_id: "evt-35",
      epoch: "boot-6dd9",
      revision: "35",
      changes: [
        {
          type: "observation",
          target: BRIGHTNESS,
          device_id: DEVICE_ID,
          value: 75,
          quality: "confirmed",
          observed_utc_ms: 1766352001000,
          revision: "35",
        },
        { type: "availability", device_id: DEVICE_ID, available: false },
      ],
    });
    expect(report.observations).toEqual([BRIGHTNESS]);
    expect(report.devices).toEqual([DEVICE_ID]);
    expect(projection.observations.get(BRIGHTNESS)).toMatchObject({
      value: 75,
      device_id: DEVICE_ID,
    });
    expect(projection.observations.get(BRIGHTNESS)).not.toBe(observation);
    expect(projection.devices.get(DEVICE_ID)?.available).toBe(false);
    expect(projection.devices.get(DEVICE_ID)).not.toBe(device);

    const noop = projection.applyEvent({
      type: "availability",
      event_id: "evt-36",
      epoch: "boot-6dd9",
      revision: "36",
      device_id: DEVICE_ID,
      available: false,
    });
    expect(noop).toEqual({ observations: [], devices: [] });
    const commandResult = projection.applyEvent({
      type: "command_result",
      event_id: "evt-37",
      epoch: "boot-6dd9",
      revision: "37",
      command_id: "cmd-1",
      status: "confirmed",
    });
    expect(commandResult).toEqual({ observations: [], devices: [] });
  });

  test("associates opaque targets with their declared owners, never ID prefixes", () => {
    const projection = new DashboardProjection();
    const snapshot = sampleSnapshot();
    projection.applySnapshot(snapshot);
    expect(projection.deviceForTarget(BRIGHTNESS)?.id).toBe(DEVICE_ID);
    expect(projection.deviceForTarget(`${DEVICE_ID}/main/power`)).toBeUndefined();
    expect(projection.descriptorsForDevice(DEVICE_ID)).toEqual(snapshot.descriptors);

    const other = "a".repeat(32);
    const moved = sampleSnapshot();
    moved.devices.push({ ...moved.devices[0]!, id: other });
    moved.descriptors[0]!.device_id = other;
    moved.observations[0]!.device_id = other;
    const report = projection.applySnapshot(moved);
    expect(report.descriptors.changed).toEqual([BRIGHTNESS]);
    expect(report.observations.changed).toEqual([BRIGHTNESS]);
    expect(projection.deviceForTarget(BRIGHTNESS)?.id).toBe(other);
    expect(projection.descriptorsForDevice(DEVICE_ID)).toEqual([]);
    expect(projection.descriptorsForDevice(other)).toEqual(moved.descriptors);
  });

  test("rejects descriptors, observations and streamed values without a device ID", () => {
    const snapshot = sampleSnapshot();
    const { device_id: _owner, ...descriptor } = snapshot.descriptors[0]!;
    const { device_id: _source, ...observation } = snapshot.observations[0]!;
    expect(() => validateDescriptor(descriptor)).toThrow(/device_id/);
    expect(() => validateObservation(observation)).toThrow(/device_id/);
    expect(() => validateDeltaChange({ type: "observation", ...observation })).toThrow(/device_id/);
    expect(() => validateDescriptor({ ...descriptor, device_id: "" })).toThrow();
    expect(() => validateObservation({ ...observation, device_id: 1 })).toThrow();
  });

  test("formats timestamps and compares values", () => {
    expect(formatUtcTimestamp(1766352000000)).toBe("2025-12-21 21:20:00 UTC");
    expect(apiValueEqual([1, 2, 3], [1, 2, 3])).toBe(true);
    expect(apiValueEqual([1, 2, 3], [1, 2, 4])).toBe(false);
  });
});
