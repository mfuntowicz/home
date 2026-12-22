import type { CommandIndicator } from "./commands";
import {
  controlAvailability,
  formatUtcTimestamp,
  type CommandGate,
} from "./dashboard";
import type {
  ApiValue,
  Descriptor,
  DescriptorKind,
  Device,
  Observation,
} from "./types";

export type ControlKind =
  | "switch"
  | "slider"
  | "numeric"
  | "selector"
  | "text"
  | "chart"
  | "button"
  | "rgb";

export interface ControlMapping {
  control: ControlKind;
  writable: boolean;
}

export const CLIMATE_KINDS: Partial<Record<DescriptorKind, true>> = {
  climate_mode: true,
  target_temperature: true,
  fan_mode: true,
  temperature: true,
  humidity: true,
};

const NUMERIC_KINDS: Partial<Record<DescriptorKind, true>> = {
  brightness: true,
  color_temperature: true,
  illuminance: true,
  temperature: true,
  humidity: true,
  battery: true,
  target_temperature: true,
  cover_position: true,
  energy: true,
  power_draw: true,
  power_flow: true,
  energy_returned: true,
  remaining_time: true,
  client_count: true,
  link_speed: true,
};

const NUMERIC_UNITS: Record<string, true> = {
  percent: true,
  tenths_c: true,
  lux: true,
  Wh: true,
  seconds: true,
  count: true,
  Mbps: true,
};

const BOOLEAN_KINDS: Partial<Record<DescriptorKind, true>> = {
  power: true,
  motion: true,
  contact: true,
  wrinkle_prevention: true,
  sanitize: true,
  machine_remote_control: true,
};

const READ_ONLY_KINDS: Partial<Record<DescriptorKind, true>> = {
  device_status: true,
  wan_status: true,
  client_count: true,
  port_state: true,
  link_speed: true,
  recording_state: true,
  event: true,
};

const ENUM_STATUS_KINDS: Partial<Record<DescriptorKind, true>> = {
  device_status: true,
  wan_status: true,
  port_state: true,
  recording_state: true,
};

const MACHINE_ACTIONS: readonly string[] = ["start", "pause", "stop"];

const SLIDER_KINDS: Partial<Record<DescriptorKind, true>> = {
  brightness: true,
  cover_position: true,
  color_temperature: true,
};

const KIND_LABELS: Record<DescriptorKind, string> = {
  power: "Power",
  brightness: "Brightness",
  color_temperature: "Color temperature",
  rgb: "Color",
  motion: "Motion",
  illuminance: "Illuminance",
  contact: "Contact",
  temperature: "Temperature",
  humidity: "Humidity",
  battery: "Battery",
  button: "Button",
  climate_mode: "Climate mode",
  target_temperature: "Target temperature",
  fan_mode: "Fan mode",
  cover_position: "Cover position",
  cover_action: "Cover action",
  energy: "Energy",
  power_draw: "Power draw",
  power_flow: "Power flow",
  energy_returned: "Returned energy",
  machine_state: "Machine state",
  remaining_time: "Remaining time",
  machine_action: "Machine action",
  wrinkle_prevention: "Wrinkle prevention",
  sanitize: "Sanitize",
  machine_remote_control: "Machine remote control",
  device_status: "Device status",
  wan_status: "WAN status",
  client_count: "Client count",
  port_state: "Port state",
  link_speed: "Link speed",
  recording_state: "Recording state",
  event: "Event",
};

function friendlyEnumText(value: string): string {
  const spaced = value
    .replace(/[_-]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (spaced.length === 0) {
    return value;
  }
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

function formatDurationSeconds(value: number): string {
  if (!Number.isFinite(value) || !Number.isInteger(value)) {
    return `${value} s`;
  }
  if (value < 0) {
    return `${value} s`;
  }
  const hours = Math.floor(value / 3600);
  const minutes = Math.floor((value % 3600) / 60);
  const seconds = value % 60;
  const parts: string[] = [];
  if (hours > 0) {
    parts.push(`${hours} h`);
  }
  if (minutes > 0) {
    parts.push(`${minutes} min`);
  }
  if (seconds > 0 || parts.length === 0) {
    parts.push(`${seconds} s`);
  }
  return parts.join(" ");
}

function isNumericDescriptor(descriptor: Descriptor): boolean {
  return (
    NUMERIC_KINDS[descriptor.kind] === true ||
    NUMERIC_UNITS[descriptor.unit] === true
  );
}

export function mapDescriptorControl(descriptor: Descriptor): ControlMapping {
  if (READ_ONLY_KINDS[descriptor.kind] === true) {
    return {
      control: isNumericDescriptor(descriptor) ? "chart" : "text",
      writable: false,
    };
  }
  if (descriptor.access === "action") {
    return { control: "button", writable: true };
  }
  if (descriptor.access === "read") {
    return {
      control: isNumericDescriptor(descriptor) ? "chart" : "text",
      writable: false,
    };
  }
  if (descriptor.enum_values !== undefined && descriptor.enum_values.length > 0) {
    return { control: "selector", writable: true };
  }
  if (descriptor.kind === "rgb" || descriptor.unit === "rgb") {
    return { control: "rgb", writable: true };
  }
  if (
    descriptor.unit === "boolean" ||
    BOOLEAN_KINDS[descriptor.kind] === true
  ) {
    return { control: "switch", writable: true };
  }
  if (isNumericDescriptor(descriptor)) {
    const bounded = descriptor.min !== undefined && descriptor.max !== undefined;
    if (
      bounded &&
      (descriptor.unit === "percent" || SLIDER_KINDS[descriptor.kind] === true)
    ) {
      return { control: "slider", writable: true };
    }
    return { control: "numeric", writable: true };
  }
  // Unknown semantic combinations render read-only instead of inventing a control.
  return { control: "text", writable: false };
}

export function controlLabel(kind: DescriptorKind): string {
  return KIND_LABELS[kind];
}

/** Formats a wire value as plain text. The result is never interpreted as markup or a URL. */
export function formatApiValue(
  descriptor: Descriptor,
  value: ApiValue | undefined,
): string {
  if (value === undefined) {
    return "No observation";
  }
  if (value === null) {
    return "—";
  }
  if (descriptor.kind === "event" && value === "trigger") {
    return "—";
  }
  if (typeof value === "boolean") {
    if (descriptor.kind === "motion") {
      return value ? "Detected" : "Clear";
    }
    if (descriptor.kind === "contact") {
      return value ? "Open" : "Closed";
    }
    return value ? "On" : "Off";
  }
  if (
    typeof value === "string" &&
    (descriptor.kind === "machine_state" ||
      ENUM_STATUS_KINDS[descriptor.kind] === true ||
      (descriptor.access === "read" &&
        descriptor.enum_values !== undefined &&
        descriptor.enum_values.length > 0))
  ) {
    return friendlyEnumText(value);
  }
  if (Array.isArray(value)) {
    return `rgb(${value[0]}, ${value[1]}, ${value[2]})`;
  }
  if (typeof value === "number") {
    switch (descriptor.unit) {
      case "tenths_c":
        return `${(value / 10).toFixed(1)} °C`;
      case "percent":
        return `${value}%`;
      case "lux":
        return `${value} lx`;
      case "Wh":
        return `${value} Wh`;
      case "seconds":
        return formatDurationSeconds(value);
      case "count":
        return String(Math.trunc(value));
      case "Mbps":
        return `${value} Mbps`;
      default:
        return descriptor.unit === "symbol"
          ? String(value)
          : `${value} ${descriptor.unit}`;
    }
  }
  return value;
}

export interface ControlView {
  target: string;
  kind: DescriptorKind;
  label: string;
  unit: string;
  access: Descriptor["access"];
  control: ControlKind;
  writable: boolean;
  value: ApiValue | undefined;
  displayValue: string;
  desiredDisplay: string | null;
  safeColor: string | null;
  min?: number;
  max?: number;
  step?: number;
  precision?: number;
  enumValues?: string[];
  observedUtcMs: number | null;
  observedLabel: string | null;
  quality: Observation["quality"] | null;
  pendingCommandId: string | null;
  statusCommandId: string | null;
  pending: CommandIndicator | null;
  enabled: boolean;
  disabledReason: string | null;
  isAction: boolean;
  buttonLabel: string;
}

export interface PendingLookup {
  blocking: boolean;
  indicator: CommandIndicator | null;
  commandId?: string | null;
}

function safeRgbColor(value: ApiValue | undefined): string | null {
  if (!Array.isArray(value) || value.length !== 3) {
    return null;
  }
  const [red, green, blue] = value;
  if (
    !Number.isInteger(red) ||
    !Number.isInteger(green) ||
    !Number.isInteger(blue) ||
    red < 0 ||
    red > 255 ||
    green < 0 ||
    green > 255 ||
    blue < 0 ||
    blue > 255
  ) {
    return null;
  }
  return `rgb(${red}, ${green}, ${blue})`;
}

export function buildControlView(
  descriptor: Descriptor,
  observation: Observation | undefined,
  device: Device | undefined,
  gate: CommandGate,
  pending: PendingLookup,
): ControlView {
  const mapping = mapDescriptorControl(descriptor);
  const availability = controlAvailability(
    descriptor,
    device,
    gate,
    pending.blocking,
  );
  let disabledReason = availability.reason;
  const enabled = availability.enabled && mapping.writable;
  if (!enabled && disabledReason === null) {
    disabledReason = "Capability does not have a supported control";
  }
  const value = observation?.value;
  const view: ControlView = {
    target: descriptor.target,
    kind: descriptor.kind,
    label: controlLabel(descriptor.kind),
    unit: descriptor.unit,
    access: descriptor.access,
    control: mapping.control,
    writable: mapping.writable,
    value,
    displayValue: formatApiValue(descriptor, value),
    desiredDisplay:
      observation?.desired !== undefined
        ? formatApiValue(descriptor, observation.desired)
        : null,
    safeColor: descriptor.kind === "rgb" ? safeRgbColor(value) : null,
    observedUtcMs: observation?.observed_utc_ms ?? null,
    observedLabel:
      observation !== undefined
        ? formatUtcTimestamp(observation.observed_utc_ms)
        : null,
    quality: observation?.quality ?? null,
    pendingCommandId: observation?.pending_command_id ?? null,
    statusCommandId:
      pending.commandId ?? observation?.pending_command_id ?? null,
    pending: pending.indicator,
    enabled,
    disabledReason: enabled ? null : disabledReason,
    isAction: descriptor.access === "action",
    buttonLabel:
      descriptor.kind === "cover_action"
        ? "Run cover action"
        : descriptor.kind === "machine_action"
          ? "Run machine action"
          : descriptor.kind === "button"
            ? "Press button"
            : "Run action",
  };
  if (descriptor.min !== undefined) {
    view.min = descriptor.min;
  }
  if (descriptor.max !== undefined) {
    view.max = descriptor.max;
  }
  if (descriptor.step !== undefined) {
    view.step = descriptor.step;
  }
  if (descriptor.precision !== undefined) {
    view.precision = descriptor.precision;
  }
  if (descriptor.enum_values !== undefined) {
    view.enumValues = [...descriptor.enum_values];
  } else if (descriptor.kind === "machine_action") {
    view.enumValues = [...MACHINE_ACTIONS];
  }
  return view;
}

export interface ControlCardView {
  id: string;
  title: string;
  climate: boolean;
  controls: ControlView[];
}

export interface DeviceView {
  id: string;
  name: string;
  areaId: string | null;
  available: boolean;
  cards: ControlCardView[];
  lastObservedUtcMs: number | null;
  lastObservedLabel: string | null;
  viewOnly: boolean;
  viewOnlyReason: string | null;
}

export function buildDeviceView(
  device: Device,
  descriptors: Descriptor[],
  observationFor: (target: string) => Observation | undefined,
  gate: CommandGate,
  pendingFor: (target: string) => PendingLookup,
): DeviceView {
  const climateControls: ControlView[] = [];
  const cards: ControlCardView[] = [];
  let lastObservedUtcMs: number | null = null;
  for (const descriptor of descriptors) {
    const observation = observationFor(descriptor.target);
    if (observation !== undefined) {
      if (
        lastObservedUtcMs === null ||
        observation.observed_utc_ms > lastObservedUtcMs
      ) {
        lastObservedUtcMs = observation.observed_utc_ms;
      }
    }
    const control = buildControlView(
      descriptor,
      observation,
      device,
      gate,
      pendingFor(descriptor.target),
    );
    if (CLIMATE_KINDS[descriptor.kind] === true) {
      climateControls.push(control);
    } else {
      cards.push({
        id: `cap:${descriptor.target}`,
        title: control.label,
        climate: false,
        controls: [control],
      });
    }
  }
  if (climateControls.length > 0) {
    cards.unshift({
      id: "climate",
      title: "Climate",
      climate: true,
      controls: climateControls,
    });
  }
  const viewOnly = gate.stale || gate.phase !== "live";
  const viewOnlyReason = gate.stale
    ? "Snapshot is stale — controls are view-only"
    : gate.phase !== "live"
      ? "Waiting for live events — controls are view-only"
      : null;
  return {
    id: device.id,
    name: device.name,
    areaId: device.area_id ?? null,
    available: device.available,
    cards,
    lastObservedUtcMs,
    lastObservedLabel:
      lastObservedUtcMs !== null
        ? formatUtcTimestamp(lastObservedUtcMs)
        : null,
    viewOnly,
    viewOnlyReason,
  };
}
