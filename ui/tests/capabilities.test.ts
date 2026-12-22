import { describe, expect, test } from "bun:test";
import {
  buildControlView,
  buildDeviceView,
  controlLabel,
  formatApiValue,
  mapDescriptorControl,
  type ControlKind,
} from "../src/lib/capabilities";
import {
  indicatorForCommand,
  type CommandIndicator,
  type PendingCommand,
} from "../src/lib/commands";
import type { CommandGate } from "../src/lib/dashboard";
import type { Descriptor, Device, Observation } from "../src/lib/types";
import type { PendingLookup as CapabilityPendingLookup } from "../src/lib/capabilities";

const LIVE_GATE: CommandGate = { stale: false, phase: "live" };
const STALE_GATE: CommandGate = { stale: true, phase: "stale" };

const NO_PENDING: CapabilityPendingLookup = {
  blocking: false,
  indicator: null,
};

function pendingLookup(
  indicator: CommandIndicator | null,
  commandId: string | null = null,
): CapabilityPendingLookup {
  return { blocking: true, indicator, commandId };
}

describe("capability to control mapping", () => {
  const cases: Array<{
    name: string;
    descriptor: Descriptor;
    control: ControlKind;
    writable: boolean;
  }> = [
    {
      name: "boolean power becomes a switch",
      descriptor: {
        target: "lamp/main/power",
        device_id: "lamp",
        kind: "power",
        unit: "boolean",
        access: "read_write",
      },
      control: "switch",
      writable: true,
    },
    {
      name: "bounded percentage brightness becomes a slider",
      descriptor: {
        target: "lamp/main/brightness",
        device_id: "lamp",
        kind: "brightness",
        unit: "percent",
        access: "read_write",
        min: 0,
        max: 100,
        step: 1,
        precision: 0,
      },
      control: "slider",
      writable: true,
    },
    {
      name: "bounded target temperature becomes a numeric input",
      descriptor: {
        target: "climate/main/target_temperature",
        device_id: "climate",
        kind: "target_temperature",
        unit: "tenths_c",
        access: "read_write",
        min: 100,
        max: 300,
        step: 5,
        precision: 1,
      },
      control: "numeric",
      writable: true,
    },
    {
      name: "enum capability becomes a selector",
      descriptor: {
        target: "climate/main/climate_mode",
        device_id: "climate",
        kind: "climate_mode",
        unit: "symbol",
        access: "read_write",
        enum_values: ["off", "heat"],
      },
      control: "selector",
      writable: true,
    },
    {
      name: "RGB capability becomes RGB inputs",
      descriptor: {
        target: "lamp/main/rgb",
        device_id: "lamp",
        kind: "rgb",
        unit: "rgb",
        access: "read_write",
      },
      control: "rgb",
      writable: true,
    },
    {
      name: "read-only boolean becomes text",
      descriptor: {
        target: "sensor/main/motion",
        device_id: "sensor",
        kind: "motion",
        unit: "boolean",
        access: "read",
      },
      control: "text",
      writable: false,
    },
    {
      name: "read-only numeric becomes a chart",
      descriptor: {
        target: "meter/main/power_draw",
        device_id: "meter",
        kind: "power_draw",
        unit: "W",
        access: "read",
      },
      control: "chart",
      writable: false,
    },
    {
      name: "action capability becomes an explicit button",
      descriptor: {
        target: "blind/main/cover_action",
        device_id: "blind",
        kind: "cover_action",
        unit: "symbol",
        access: "action",
        enum_values: ["open", "close"],
      },
      control: "button",
      writable: true,
    },
    {
      name: "unknown semantic combination stays read-only text",
      descriptor: {
        target: "climate/main/fan_mode",
        device_id: "climate",
        kind: "fan_mode",
        unit: "symbol",
        access: "read_write",
      },
      control: "text",
      writable: false,
    },
  ];

  for (const item of cases) {
    test(item.name, () => {
      expect(mapDescriptorControl(item.descriptor)).toEqual({
        control: item.control,
        writable: item.writable,
      });
    });
  }

  test("energy flow kinds become read-only charts with labels", () => {
    const powerFlow: Descriptor = {
      target: "meter/main/power_flow",
      device_id: "meter",
      kind: "power_flow",
      unit: "W",
      access: "read",
      min: -100000,
      max: 100000,
    };
    const energyReturned: Descriptor = {
      target: "meter/main/energy_returned",
      device_id: "meter",
      kind: "energy_returned",
      unit: "Wh",
      access: "read",
    };
    expect(mapDescriptorControl(powerFlow)).toEqual({
      control: "chart",
      writable: false,
    });
    expect(mapDescriptorControl(energyReturned)).toEqual({
      control: "chart",
      writable: false,
    });
    expect(controlLabel("power_flow")).toBe("Power flow");
    expect(controlLabel("energy_returned")).toBe("Returned energy");
  });

  test("formats wire values with explicit units", () => {
    const temp: Descriptor = {
      target: "climate/main/temperature",
      device_id: "climate",
      kind: "temperature",
      unit: "tenths_c",
      access: "read",
    };
    const percent: Descriptor = {
      target: "lamp/main/brightness",
      device_id: "lamp",
      kind: "brightness",
      unit: "percent",
      access: "read_write",
      min: 0,
      max: 100,
    };
    const rgb: Descriptor = {
      target: "lamp/main/rgb",
      device_id: "lamp",
      kind: "rgb",
      unit: "rgb",
      access: "read_write",
    };
    const motion: Descriptor = {
      target: "sensor/main/motion",
      device_id: "sensor",
      kind: "motion",
      unit: "boolean",
      access: "read",
    };
    expect(formatApiValue(temp, 215)).toBe("21.5 °C");
    expect(formatApiValue(percent, 40)).toBe("40%");
    expect(formatApiValue(rgb, [255, 128, 0])).toBe("rgb(255, 128, 0)");
    expect(formatApiValue(motion, true)).toBe("Detected");
    expect(formatApiValue(motion, false)).toBe("Clear");
    expect(formatApiValue(temp, undefined)).toBe("No observation");
    expect(formatApiValue(percent, null)).toBe("—");
  });
});

describe("climate grouping and device views", () => {
  const device: Device = {
    id: "living-room-climate",
    instance_id: "daikin-1",
    name: "Living room climate",
    area_id: "living-room",
    available: true,
  };
  const descriptors: Descriptor[] = [
    {
      target: "living-room-climate/main/climate_mode",
      device_id: device.id,
      kind: "climate_mode",
      unit: "symbol",
      access: "read_write",
      enum_values: ["off", "heat"],
    },
    {
      target: "living-room-climate/main/target_temperature",
      device_id: device.id,
      kind: "target_temperature",
      unit: "tenths_c",
      access: "read_write",
      min: 100,
      max: 300,
      step: 5,
      precision: 1,
    },
    {
      target: "living-room-climate/main/temperature",
      device_id: device.id,
      kind: "temperature",
      unit: "tenths_c",
      access: "read",
    },
    {
      target: "living-room-climate/main/fan_mode",
      device_id: device.id,
      kind: "fan_mode",
      unit: "symbol",
      access: "read_write",
      enum_values: ["auto", "low", "high"],
    },
    {
      target: "living-room-climate/main/brightness",
      device_id: device.id,
      kind: "brightness",
      unit: "percent",
      access: "read_write",
      min: 0,
      max: 100,
      step: 1,
      precision: 0,
    },
  ];
  const observations = new Map<string, Observation>([
    [
      "living-room-climate/main/climate_mode",
      {
        target: "living-room-climate/main/climate_mode",
        device_id: device.id,
        value: "heat",
        quality: "confirmed",
        observed_utc_ms: 1766352000000,
        revision: "34",
      },
    ],
    [
      "living-room-climate/main/target_temperature",
      {
        target: "living-room-climate/main/target_temperature",
        device_id: device.id,
        value: 215,
        quality: "confirmed",
        observed_utc_ms: 1766352001000,
        revision: "34",
      },
    ],
    [
      "living-room-climate/main/temperature",
      {
        target: "living-room-climate/main/temperature",
        device_id: device.id,
        value: 205,
        quality: "confirmed",
        observed_utc_ms: 1766352002000,
        revision: "34",
      },
    ],
    [
      "living-room-climate/main/fan_mode",
      {
        target: "living-room-climate/main/fan_mode",
        device_id: device.id,
        value: "auto",
        quality: "confirmed",
        observed_utc_ms: 1766352000000,
        revision: "34",
      },
    ],
    [
      "living-room-climate/main/brightness",
      {
        target: "living-room-climate/main/brightness",
        device_id: device.id,
        value: 60,
        quality: "confirmed",
        observed_utc_ms: 1766352000000,
        revision: "34",
      },
    ],
  ]);

  test("groups all climate capabilities into one card", () => {
    const view = buildDeviceView(
      device,
      descriptors,
      (target) => observations.get(target),
      LIVE_GATE,
      () => NO_PENDING,
    );
    expect(view.viewOnly).toBe(false);
    expect(view.cards.map((card) => card.id)).toEqual([
      "climate",
      "cap:living-room-climate/main/brightness",
    ]);
    const climateCard = view.cards[0]!;
    expect(climateCard.climate).toBe(true);
    expect(climateCard.title).toBe("Climate");
    expect(climateCard.controls.map((control) => control.target)).toEqual([
      "living-room-climate/main/climate_mode",
      "living-room-climate/main/target_temperature",
      "living-room-climate/main/temperature",
      "living-room-climate/main/fan_mode",
    ]);
    expect(climateCard.controls.map((control) => control.control)).toEqual([
      "selector",
      "numeric",
      "chart",
      "selector",
    ]);
    expect(climateCard.controls.map((control) => control.enabled)).toEqual([
      true,
      true,
      false,
      true,
    ]);
    expect(view.cards[1]!.controls[0]!.control).toBe("slider");
    expect(view.lastObservedLabel).toBe("2025-12-21 21:20:02 UTC");
  });

  test("marks stale snapshots view-only and disables every writable control", () => {
    const view = buildDeviceView(
      device,
      descriptors,
      (target) => observations.get(target),
      STALE_GATE,
      () => NO_PENDING,
    );
    expect(view.viewOnly).toBe(true);
    expect(view.viewOnlyReason).toContain("stale");
    for (const card of view.cards) {
      for (const control of card.controls) {
        expect(control.enabled).toBe(false);
      }
    }
    const mode = view.cards[0]!.controls[0]!;
    expect(mode.disabledReason).toBe("View-only while the snapshot is stale");
  });

  test("blocks unavailable devices and pending targets, showing uncertain indicators", () => {
    const unavailableView = buildDeviceView(
      { ...device, available: false },
      descriptors,
      (target) => observations.get(target),
      LIVE_GATE,
      () => NO_PENDING,
    );
    expect(unavailableView.cards[0]!.controls[0]!.disabledReason).toBe(
      "Device is unavailable",
    );

    const pendingCommand: PendingCommand = {
      commandId: "cmd-unknown",
      target: "living-room-climate/main/climate_mode",
      value: "heat",
      status: "unknown",
      message: "Acknowledgement lost",
      uncertain: true,
      createdAtMs: 1,
    };
    const indicator = indicatorForCommand(pendingCommand);
    const pendingView = buildDeviceView(
      device,
      descriptors,
      (target) => observations.get(target),
      LIVE_GATE,
      (target) =>
        target === "living-room-climate/main/climate_mode"
          ? pendingLookup(indicator, "cmd-unknown")
          : NO_PENDING,
    );
    const mode = pendingView.cards[0]!.controls[0]!;
    expect(mode.enabled).toBe(false);
    expect(mode.disabledReason).toBe(
      "A command is already pending for this target",
    );
    expect(mode.pending).toEqual(indicator);
    expect(mode.pending?.tone).toBe("uncertain");
    expect(mode.pending?.requiresStatusCheck).toBe(true);
    expect(mode.statusCommandId).toBe("cmd-unknown");

    const unsupported = buildControlView(
      {
        target: "unknown/main/capability",
        device_id: device.id,
        kind: "fan_mode",
        unit: "symbol",
        access: "read_write",
      },
      undefined,
      device,
      LIVE_GATE,
      NO_PENDING,
    );
    expect(unsupported.enabled).toBe(false);
    expect(unsupported.disabledReason).toBe(
      "Capability does not have a supported control",
    );
  });

  test("never emits links, HTML sinks, or unsafe color styles from descriptors", () => {
    const maliciousDevice: Device = {
      id: "evil-device",
      instance_id: "evil",
      name: "<img src=x onerror=alert(1)>",
      available: true,
    };
    const maliciousDescriptors: Descriptor[] = [
      {
        target: "evil-device/main/mode",
        device_id: maliciousDevice.id,
        kind: "climate_mode",
        unit: "symbol",
        access: "read_write",
        enum_values: ["javascript:alert(1)", "<script>alert(1)</script>"],
      },
      {
        target: "evil-device/main/rgb",
        device_id: maliciousDevice.id,
        kind: "rgb",
        unit: "rgb",
        access: "read_write",
      },
      {
        target: "evil-device/main/note",
        device_id: maliciousDevice.id,
        kind: "motion",
        unit: "boolean",
        access: "read",
      },
    ];
    const observationMap = new Map<string, Observation>([
      [
        "evil-device/main/mode",
        {
          target: "evil-device/main/mode",
          device_id: maliciousDevice.id,
          value: "javascript:alert(1)",
          quality: "confirmed",
          observed_utc_ms: 1766352000000,
          revision: "34",
        },
      ],
      [
        "evil-device/main/rgb",
        {
          target: "evil-device/main/rgb",
          device_id: maliciousDevice.id,
          value: "javascript:alert(1)",
          quality: "confirmed",
          observed_utc_ms: 1766352000000,
          revision: "34",
        },
      ],
      [
        "evil-device/main/note",
        {
          target: "evil-device/main/note",
          device_id: maliciousDevice.id,
          value: "<svg onload=alert(1)>",
          quality: "confirmed",
          observed_utc_ms: 1766352000000,
          revision: "34",
        },
      ],
    ]);
    const view = buildDeviceView(
      maliciousDevice,
      maliciousDescriptors,
      (target) => observationMap.get(target),
      LIVE_GATE,
      () => NO_PENDING,
    );
    const forbiddenKeys = new Set(["href", "src", "url", "action", "formaction"]);
    const visit = (value: unknown): void => {
      if (Array.isArray(value)) {
        for (const item of value) {
          visit(item);
        }
        return;
      }
      if (typeof value === "object" && value !== null) {
        for (const [key, child] of Object.entries(value)) {
          expect(forbiddenKeys.has(key.toLowerCase()), key).toBe(false);
          visit(child);
        }
      }
    };
    visit(view);
    const selector = view.cards[0]!.controls[0]!;
    expect(selector.enumValues).toEqual([
      "javascript:alert(1)",
      "<script>alert(1)</script>",
    ]);
    expect(selector.displayValue).toBe("javascript:alert(1)");
    const rgb = view.cards[1]!.controls[0]!;
    expect(rgb.safeColor).toBeNull();
    expect(rgb.displayValue).toBe("javascript:alert(1)");
    const text = view.cards[2]!.controls[0]!;
    expect(text.displayValue).toBe("<svg onload=alert(1)>");

    const validRgb = buildControlView(
      {
        target: "dev/main/rgb",
        device_id: "dev",
        kind: "rgb",
        unit: "rgb",
        access: "read_write",
      },
      {
        target: "dev/main/rgb",
        device_id: "dev",
        value: [1, 2, 3],
        quality: "confirmed",
        observed_utc_ms: 1,
        revision: "1",
      },
      { id: "dev", instance_id: "i", name: "Device", available: true },
      LIVE_GATE,
      NO_PENDING,
    );
    expect(validRgb.safeColor).toBe("rgb(1, 2, 3)");
  });
});
