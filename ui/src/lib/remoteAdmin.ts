import { parseStrictJson } from "./json";
import {
  MAX_REMOTE_TARGETS,
  validateRemoteEnrollFinishRequest,
  validateRemoteEnrollStartRequest,
  validateRemotePolicyRequest,
  validateRemoteWebAuthnAssertion,
} from "./validate";
import type {
  ApiValue,
  Descriptor,
  Device,
  RemoteEnrollFinishRequest,
  RemoteEnrollStartRequest,
  RemoteGrantResponse,
  RemoteKillSwitchRequest,
  RemotePolicyRequest,
  RemotePolicyTarget,
  RemoteStatusResponse,
  RemoteTargetKind,
  RemoteWebAuthnAssertion,
} from "./types";

export type RemoteEditableKind = RemoteTargetKind;

export type RemoteValueInput =
  | {
      kind: "boolean";
      options: ReadonlyArray<{ value: boolean; label: string }>;
    }
  | { kind: "climate"; options: ReadonlyArray<{ value: string; label: string }> }
  | {
      kind: "numeric_range";
      min: number;
      max: number;
      step: number;
      label: string;
    }
  | { kind: "rgb"; label: string };

export interface RemoteTargetOption {
  target: string;
  kind: RemoteEditableKind;
  label: string;
  input: RemoteValueInput;
}

export interface RemoteCredentialDisplay {
  credentialId: string;
  fingerprint: string;
}

export interface RemoteGrantDisplay extends RemoteCredentialDisplay {
  grantId: string;
  expiryLabel: string;
}

const NUMERIC_RANGE_LABELS = {
  brightness: "Allowed brightness range (min, max)",
  color_temperature: "Allowed color-temperature range (min, max)",
  target_temperature: "Allowed target temperature range (min, max in tenths of °C)",
};

function remoteForbiddenTargetTokens(): readonly string[] {
  return [
    "admin",
    "safety_override",
    "safety-override",
    "lock",
    "alarm",
    "pairing",
    "shell",
    "firmware",
    "raw_packet",
    "raw-packet",
    "raw_packets",
    "raw-packets",
    "secret_export",
    "secret-export",
    "model_install",
    "model-install",
    "credential",
    "credentials",
  ];
}

function isRemoteTargetAllowed(target: string): boolean {
  if (target.length === 0 || target.length > 256) {
    return false;
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9._:/-]*$/.test(target)) {
    return false;
  }
  const lower = target.toLowerCase();
  return !remoteForbiddenTargetTokens().some((token) =>
    lower.includes(token),
  );
}

function isRemoteEditableKind(kind: string): kind is RemoteEditableKind {
  return (
    kind === "power" ||
    kind === "brightness" ||
    kind === "color_temperature" ||
    kind === "rgb" ||
    kind === "climate_mode" ||
    kind === "target_temperature"
  );
}

function deviceLabel(
  descriptor: Descriptor,
  devices: readonly Device[] | undefined,
): string {
  const device = devices?.find((item) => item.id === descriptor.device_id);
  return device === undefined ? descriptor.target : `${device.name} · ${descriptor.target}`;
}

export function remoteTargetOptions(
  descriptors: readonly Descriptor[],
  devices?: readonly Device[],
): RemoteTargetOption[] {
  const options: RemoteTargetOption[] = [];
  const seen = new Set<string>();
  for (const descriptor of descriptors) {
    if (descriptor.access === "read") {
      continue;
    }
    if (!isRemoteEditableKind(descriptor.kind)) {
      continue;
    }
    if (!isRemoteTargetAllowed(descriptor.target) || seen.has(descriptor.target)) {
      continue;
    }
    if (descriptor.kind === "climate_mode") {
      const enumValues = descriptor.enum_values;
      if (enumValues !== undefined) {
        const approved = enumValues.filter(
          (value) => value === "heat" || value === "off",
        );
        if (approved.length === 0) {
          continue;
        }
      }
    }
    let input: RemoteValueInput;
    if (descriptor.kind === "power") {
      input = {
        kind: "boolean",
        options: [
          { value: true, label: "On" },
          { value: false, label: "Off" },
        ],
      };
    } else if (descriptor.kind === "climate_mode") {
      input = {
        kind: "climate",
        options: [
          { value: "heat", label: "Heat" },
          { value: "off", label: "Off" },
        ],
      };
    } else if (descriptor.kind === "rgb") {
      input = { kind: "rgb", label: "Allowed RGB color (r,g,b)" };
    } else {
      const { min, max } = descriptor;
      if (min === undefined || max === undefined || min > max) {
        continue;
      }
      input = {
        kind: "numeric_range",
        min,
        max,
        step: descriptor.step ?? 1,
        label: NUMERIC_RANGE_LABELS[descriptor.kind],
      };
    }
    seen.add(descriptor.target);
    options.push({
      target: descriptor.target,
      kind: descriptor.kind,
      label: deviceLabel(descriptor, devices),
      input,
    });
    if (options.length >= MAX_REMOTE_TARGETS) {
      break;
    }
  }
  return options.sort((left, right) =>
    left.target.localeCompare(right.target),
  );
}

export function parseRemoteNumericRange(
  text: string,
  min: number,
  max: number,
  step: number,
): [number, number] {
  const parts = text
    .trim()
    .split(/[\s,;]+/)
    .filter((part) => part.length > 0);
  if (parts.length !== 2) {
    throw new Error("Enter exactly two comma-separated range endpoints.");
  }
  const values: number[] = [];
  for (const part of parts) {
    if (!/^-?[0-9]+$/.test(part)) {
      throw new Error(`Range endpoints must be integers; received '${part}'.`);
    }
    const value = Number(part);
    if (!Number.isSafeInteger(value)) {
      throw new Error(`Range endpoints must be safe integers; received '${part}'.`);
    }
    if (value < min || value > max) {
      throw new Error(`Range endpoint ${value} is outside ${min}–${max}.`);
    }
    if (step > 0 && (value - min) % step !== 0) {
      throw new Error(`Range endpoint ${value} is not aligned to step ${step}.`);
    }
    values.push(value);
  }
  const rangeMinimum = values[0] as number;
  const rangeMaximum = values[1] as number;
  if (rangeMinimum > rangeMaximum) {
    throw new Error(
      `Range minimum ${rangeMinimum} must not exceed maximum ${rangeMaximum}.`,
    );
  }
  return [rangeMinimum, rangeMaximum];
}

export function parseRemoteRgbValues(text: string): [number, number, number] {
  const parts = text.trim().split(/[\s,;]+/).filter((part) => part.length > 0);
  if (parts.length !== 3) {
    throw new Error("Enter exactly three comma-separated RGB values.");
  }
  const values = parts.map((part) => {
    if (!/^[0-9]+$/.test(part)) {
      throw new Error(`RGB components must be non-negative integers; received '${part}'.`);
    }
    const value = Number(part);
    if (value < 0 || value > 255) {
      throw new Error(`RGB components must be between 0 and 255; received ${value}.`);
    }
    return value;
  });
  return [values[0] as number, values[1] as number, values[2] as number];
}

function validateSelectedValuesAgainstInput(
  target: string,
  option: RemoteTargetOption,
  values: readonly ApiValue[],
): void {
  if (values.length === 0) {
    throw new Error(`Select at least one allowed value for ${target}.`);
  }
  if (values.length > 128) {
    throw new Error(`Allowed values for ${target} exceed the limit of 128.`);
  }
  if (option.input.kind === "boolean") {
    for (const value of values) {
      if (typeof value !== "boolean") {
        throw new Error(`Allowed values for ${target} must be boolean.`);
      }
    }
    return;
  }
  if (option.input.kind === "climate") {
    for (const value of values) {
      if (value !== "heat" && value !== "off") {
        throw new Error(`Allowed values for ${target} must be heat or off.`);
      }
    }
    return;
  }
  if (option.input.kind === "numeric_range") {
    if (
      values.length !== 2 ||
      typeof values[0] !== "number" ||
      typeof values[1] !== "number" ||
      (values[0] as number) > (values[1] as number)
    ) {
      throw new Error(`Allowed values for ${target} must be exactly [min, max].`);
    }
    return;
  }
  if (values.length !== 1 || !Array.isArray(values[0]) || values[0].length !== 3) {
    throw new Error(`Allowed values for ${target} must contain exactly one RGB triple.`);
  }
  const triple = values[0] as [number, number, number];
  parseRemoteRgbValues(triple.map((value) => String(value)).join(","));
}

export function remotePolicyEditable(
  status: RemoteStatusResponse | null,
  stale: boolean,
  busy: boolean,
): boolean {
  // The enabled flag controls grants. Only a separate, explicit release
  // clears the kill switch, even when the draft disables remote control.
  return status?.kill_switch === false && !stale && !busy;
}

export function validateRemotePolicyDraft(
  enabled: boolean,
  selected: Readonly<Record<string, ApiValue[]>>,
  textValues: Readonly<Record<string, string>>,
  options: readonly RemoteTargetOption[],
): RemotePolicyRequest {
  const optionsByTarget = new Map(options.map((option) => [option.target, option]));
  const targets: RemotePolicyTarget[] = [];
  const seen = new Set<string>();
  for (const [target, selectedValues] of Object.entries(selected)) {
    if (seen.has(target)) {
      throw new Error(`Duplicate remote target '${target}'.`);
    }
    seen.add(target);
    const option = optionsByTarget.get(target);
    if (option === undefined) {
      throw new Error(`Remote target '${target}' is not currently editable.`);
    }
    if (!isRemoteTargetAllowed(target)) {
      throw new Error(`Remote target '${target}' is not allowed.`);
    }
    let values = selectedValues;
    if (option.input.kind === "numeric_range") {
      values = parseRemoteNumericRange(
        textValues[target] ?? "",
        option.input.min,
        option.input.max,
        option.input.step,
      );
    } else if (option.input.kind === "rgb") {
      values = [parseRemoteRgbValues(textValues[target] ?? "")];
    }
    validateSelectedValuesAgainstInput(target, option, values);
    targets.push({
      target,
      allowed_values: values,
    });
  }
  const request: RemotePolicyRequest = { enabled, targets };
  return validateRemotePolicyRequest(request);
}

export function parseRemoteAssertionText(text: string): RemoteWebAuthnAssertion {
  const parsed = parseStrictJson(text);
  return validateRemoteWebAuthnAssertion(parsed);
}

export function validateRemoteEnrollmentStart(
  input: RemoteEnrollStartRequest,
): RemoteEnrollStartRequest {
  return validateRemoteEnrollStartRequest(input);
}

export function validateRemoteEnrollmentFinish(
  input: {
    challenge_id: string;
    credential_id: string;
    assertion: RemoteWebAuthnAssertion;
  },
): RemoteEnrollFinishRequest {
  if (input.assertion.id !== input.credential_id || input.assertion.rawId !== input.credential_id) {
    throw new Error("The assertion does not match the reviewed credential.");
  }
  return validateRemoteEnrollFinishRequest({
    challenge_id: input.challenge_id,
    credential_id: input.credential_id,
    response: input.assertion,
  });
}

export function formatRemoteGrantExpiry(expiresMonoMs: number): string {
  return `expires at board monotonic ${expiresMonoMs} ms`;
}

export async function remoteCredentialDisplay(
  credentialId: string,
): Promise<RemoteCredentialDisplay> {
  // The board fingerprints the UTF-8 credential ID, not its decoded bytes.
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(credentialId));
  const fingerprint = Array.from(new Uint8Array(digest), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
  return { credentialId, fingerprint };
}

export function remoteGrantDisplay(
  grant: RemoteGrantResponse,
  credential: RemoteCredentialDisplay,
): RemoteGrantDisplay {
  return {
    grantId: grant.grant_id,
    credentialId: credential.credentialId,
    fingerprint: credential.fingerprint,
    expiryLabel: formatRemoteGrantExpiry(grant.expires_mono_ms),
  };
}

export function killSwitchRequest(active: boolean): RemoteKillSwitchRequest {
  return { engage: !active };
}

export function remoteKillSwitchLabel(active: boolean): string {
  return active ? "Release kill switch" : "Engage kill switch";
}

export function formatRemoteAllowedValues(
  values: readonly ApiValue[],
  kind?: RemoteTargetKind,
): string {
  if (values.length === 0) {
    return "none";
  }
  if (
    kind === "brightness" ||
    kind === "color_temperature" ||
    kind === "target_temperature"
  ) {
    if (
      values.length === 2 &&
      typeof values[0] === "number" &&
      typeof values[1] === "number"
    ) {
      return `${values[0]}–${values[1]}`;
    }
  }
  return values
    .map((value) => {
      if (typeof value === "string") {
        return value;
      }
      if (Array.isArray(value)) {
        return value.join(",");
      }
      return String(value);
    })
    .join(", ");
}