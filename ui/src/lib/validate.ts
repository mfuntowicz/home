import { ProtocolError } from "./json";
import type {
  Access,
  ApiErrorBody,
  ApiValue,
  Area,
  AuthSession,
  AuthStatus,
  AvailabilityEvent,
  Candidate,
  CommandRequest,
  CommandResponse,
  CommandResultEvent,
  CommandStatus,
  DeltaChange,
  DeltaEvent,
  Descriptor,
  DescriptorKind,
  Device,
  DiscoveryResponse,
  DiscoveryScanResponse,
  HistoryQuery,
  HistoryResponse,
  HistoryRow,
  IgnoreRequest,
  IgnoreResponse,
  Instance,
  InstancePatchRequest,
  InstanceResponse,
  InstancesResponse,
  LocatorConfirmRequest,
  LocatorConfirmResponse,
  Observation,
  PendingLocator,
  Quality,
  RemoteEnrollChallenge,
  RemoteEnrollFinishRequest,
  RemoteEnrollStartRequest,
  RemoteGrantResponse,
  RemoteKillSwitchRequest,
  RemoteOkResponse,
  RemotePolicyRequest,
  RemotePolicyTarget,
  RemoteRevokeRequest,
  RemoteStatusResponse,
  RemoteTargetStatus,
  RemoteTargetKind,
  RemoteWebAuthnAssertion,
  RemoteWebAuthnAssertionResponse,
  Rule,
  RuleAction,
  RuleCondition,
  RuleDeleteRequest,
  RuleDeleteResponse,
  RuleNestAction,
  RulePutRequest,
  RulePutResponse,
  RuleReleaseTrigger,
  RuleSchedule,
  RulesResponse,
  RuleTrigger,
  RuleWindow,
  SessionResponse,
  SetupCancelResponse,
  SetupFormField,
  SetupInput,
  SetupRequest,
  SetupResponse,
  SetupStep,
  SetupStepRequest,
  SnapshotResponse,
  SseEvent,
} from "./types";
import { COMMAND_STATUSES, MAX_HISTORY_ROWS, MAX_I64 } from "./types";

type Obj = Record<string, unknown>;

const QUALITIES: readonly Quality[] = [
  "unknown",
  "restored",
  "confirmed",
  "estimated",
  "assumed",
  "stale",
  "unavailable",
];

const ACCESSES: readonly Access[] = ["read", "read_write", "action"];

const DESCRIPTOR_KINDS: readonly DescriptorKind[] = [
  "power",
  "brightness",
  "color_temperature",
  "rgb",
  "motion",
  "illuminance",
  "contact",
  "temperature",
  "humidity",
  "battery",
  "button",
  "climate_mode",
  "target_temperature",
  "fan_mode",
  "cover_position",
  "cover_action",
  "energy",
  "power_draw",
  "power_flow",
  "energy_returned",
  "machine_state",
  "remaining_time",
  "machine_action",
  "wrinkle_prevention",
  "sanitize",
  "machine_remote_control",
  "device_status",
  "wan_status",
  "client_count",
  "port_state",
  "link_speed",
  "recording_state",
  "event",
];

const TRANSPORTS = ["mdns", "ssdp", "ble", "vendor", "manual"] as const;
const INSTANCE_STATUSES = ["connected", "disconnected", "reauth_required"] as const;
const FORM_FIELD_KINDS = ["text", "secret", "pin", "boolean", "enum", "host"] as const;
const INTEGRATION_PATTERN = /^[a-z][a-z0-9_]*$/;

const REMOTE_TARGET_KINDS: readonly RemoteTargetKind[] = [
  "power",
  "brightness",
  "color_temperature",
  "rgb",
  "climate_mode",
  "target_temperature",
];

const REMOTE_FORBIDDEN_TARGET_TOKENS = [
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

export const MAX_REMOTE_TARGETS = 256;
const MAX_REMOTE_ALLOWED_VALUES = 128;
const MAX_REMOTE_ID_LENGTH = 256;
const MAX_REMOTE_CREDENTIAL_LENGTH = 2048;
const MAX_REMOTE_ORIGIN_LENGTH = 512;
const MAX_REMOTE_RP_ID_LENGTH = 253;
const MAX_REMOTE_ASSERTION_FIELD_LENGTH = 16_384;
const MAX_REMOTE_SAFE_INTEGER = Number.MAX_SAFE_INTEGER;
const REMOTE_CLIMATE_VALUES: readonly string[] = ["heat", "off"];
const REMOTE_TARGET_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:/-]*$/;
const REMOTE_BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;
const REMOTE_BASE64URL_PATTERN = /^[A-Za-z0-9_-]+={0,2}$/;
const REMOTE_ORIGIN_PATTERN = /^https:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?$/;
const REMOTE_RP_ID_PATTERN = /^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$/;

const RULE_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]*$/;
const RULE_TIME_PATTERN = /^([01][0-9]|2[0-3]):[0-5][0-9]$/;
const RULE_WEEKDAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"] as const;
const MAX_RULE_ID_LENGTH = 64;
const MAX_RULE_VALUE_STRING_LENGTH = 64;
const MAX_RULE_CONDITIONS = 64;
const MAX_RULE_ACTIONS = 64;
const MAX_RULE_FOR_S = 604800;

function fail(message: string, path: string): never {
  throw new ProtocolError(message, path);
}

function asObject(value: unknown, path: string): Obj {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    fail("expected object", path);
  }
  return value as Obj;
}

function checkKeys(
  obj: Obj,
  path: string,
  required: readonly string[],
  optional: readonly string[] = [],
): void {
  const allowed = new Set([...required, ...optional]);
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      fail(`unknown field '${key}'`, path);
    }
  }
  for (const key of required) {
    if (!Object.prototype.hasOwnProperty.call(obj, key)) {
      fail(`missing required field '${key}'`, path);
    }
  }
}

function asString(value: unknown, path: string): string {
  if (typeof value !== "string") {
    fail("expected string", path);
  }
  return value;
}

function asNonEmptyString(value: unknown, path: string): string {
  const text = asString(value, path);
  if (text.length === 0) {
    fail("expected non-empty string", path);
  }
  return text;
}

function asId(value: unknown, path: string): string {
  return asNonEmptyString(value, path);
}

function asBoolean(value: unknown, path: string): boolean {
  if (typeof value !== "boolean") {
    fail("expected boolean", path);
  }
  return value;
}

function asInt(value: unknown, path: string, min?: number, max?: number): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    fail("expected integer", path);
  }
  if (min !== undefined && value < min) {
    fail(`integer below minimum ${min}`, path);
  }
  if (max !== undefined && value > max) {
    fail(`integer above maximum ${max}`, path);
  }
  return value;
}

function asEnum<T extends string>(
  value: unknown,
  allowed: readonly T[],
  path: string,
): T {
  if (typeof value !== "string" || !allowed.includes(value as T)) {
    fail("unknown enum value", path);
  }
  return value as T;
}

function asArray(value: unknown, path: string): unknown[] {
  if (!Array.isArray(value)) {
    fail("expected array", path);
  }
  return value;
}

function asRevision(value: unknown, path: string): string {
  const text = asString(value, path);
  if (text.length === 0 || text.length > 19 || !/^(0|[1-9][0-9]*)$/.test(text)) {
    fail("revision must be a canonical decimal string", path);
  }
  if (BigInt(text) > MAX_I64) {
    fail("revision exceeds signed 64-bit range", path);
  }
  return text;
}

function asTimestamp(value: unknown, path: string): number {
  return asInt(value, path, 0);
}

function asValue(value: unknown, path: string): ApiValue {
  if (value === null || typeof value === "boolean") {
    return value;
  }
  if (typeof value === "number") {
    return asInt(value, path);
  }
  if (typeof value === "string") {
    if (value.length === 0) {
      fail("value string must be non-empty", path);
    }
    return value;
  }
  if (Array.isArray(value)) {
    if (value.length !== 3) {
      fail("RGB value must contain exactly three integers", path);
    }
    return [
      asInt(value[0], `${path}[0]`, 0, 255),
      asInt(value[1], `${path}[1]`, 0, 255),
      asInt(value[2], `${path}[2]`, 0, 255),
    ];
  }
  return fail("invalid capability value", path);
}

function asQuality(value: unknown, path: string): Quality {
  return asEnum(value, QUALITIES, path);
}

function asNonEmptyUniqueStrings(value: unknown, path: string): string[] {
  const items = asArray(value, path).map((item, index) =>
    asNonEmptyString(item, `${path}[${index}]`),
  );
  if (new Set(items).size !== items.length) {
    fail("array items must be unique", path);
  }
  return items;
}

function asIdString(value: unknown, path: string): string {
  const text = asNonEmptyString(value, path);
  if (!INTEGRATION_PATTERN.test(text)) {
    fail("invalid identifier", path);
  }
  return text;
}

export function validateArea(value: unknown, path = "$"): Area {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["id", "name"], ["parent_id"]);
  const area: Area = {
    id: asId(obj.id, `${path}.id`),
    name: asNonEmptyString(obj.name, `${path}.name`),
  };
  if (obj.parent_id !== undefined) {
    area.parent_id = asId(obj.parent_id, `${path}.parent_id`);
  }
  return area;
}

export function validateDevice(value: unknown, path = "$"): Device {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["id", "instance_id", "name", "available"], ["area_id"]);
  const device: Device = {
    id: asId(obj.id, `${path}.id`),
    instance_id: asId(obj.instance_id, `${path}.instance_id`),
    name: asNonEmptyString(obj.name, `${path}.name`),
    available: asBoolean(obj.available, `${path}.available`),
  };
  if (obj.area_id !== undefined) {
    device.area_id = asId(obj.area_id, `${path}.area_id`);
  }
  return device;
}

export function validateDescriptor(value: unknown, path = "$"): Descriptor {
  const obj = asObject(value, path);
  checkKeys(
    obj,
    path,
    ["target", "device_id", "kind", "unit", "access"],
    ["min", "max", "step", "precision", "enum_values"],
  );
  const descriptor: Descriptor = {
    target: asId(obj.target, `${path}.target`),
    device_id: asId(obj.device_id, `${path}.device_id`),
    kind: asEnum(obj.kind, DESCRIPTOR_KINDS, `${path}.kind`),
    unit: asNonEmptyString(obj.unit, `${path}.unit`),
    access: asEnum(obj.access, ACCESSES, `${path}.access`),
  };
  if (obj.min !== undefined) {
    descriptor.min = asInt(obj.min, `${path}.min`);
  }
  if (obj.max !== undefined) {
    descriptor.max = asInt(obj.max, `${path}.max`);
  }
  if (obj.step !== undefined) {
    descriptor.step = asInt(obj.step, `${path}.step`, 1);
  }
  if (obj.precision !== undefined) {
    descriptor.precision = asInt(obj.precision, `${path}.precision`, 0, 9);
  }
  if (obj.enum_values !== undefined) {
    const values = asNonEmptyUniqueStrings(obj.enum_values, `${path}.enum_values`);
    if (values.length === 0) {
      fail("enum_values must not be empty", `${path}.enum_values`);
    }
    descriptor.enum_values = values;
  }
  return descriptor;
}

export function validateObservation(value: unknown, path = "$"): Observation {
  const obj = asObject(value, path);
  checkKeys(
    obj,
    path,
    ["target", "device_id", "value", "quality", "observed_utc_ms", "revision"],
    ["desired", "pending_command_id"],
  );
  const observation: Observation = {
    target: asId(obj.target, `${path}.target`),
    device_id: asId(obj.device_id, `${path}.device_id`),
    value: asValue(obj.value, `${path}.value`),
    quality: asQuality(obj.quality, `${path}.quality`),
    observed_utc_ms: asTimestamp(obj.observed_utc_ms, `${path}.observed_utc_ms`),
    revision: asRevision(obj.revision, `${path}.revision`),
  };
  if (obj.desired !== undefined) {
    observation.desired = asValue(obj.desired, `${path}.desired`);
  }
  if (obj.pending_command_id !== undefined) {
    observation.pending_command_id = asId(
      obj.pending_command_id,
      `${path}.pending_command_id`,
    );
  }
  return observation;
}

export function isSafeCsrfToken(value: string): boolean {
  return value.length > 0 && value.length <= 512 && /^[\x21-\x7e]+$/.test(value);
}

export function validateAuthSession(value: unknown): AuthSession {
  const obj = asObject(value, "$");
  checkKeys(obj, "$", ["authenticated", "principal", "csrf_token"]);
  if (obj.authenticated !== true) fail("expected an authenticated session", "$.authenticated");
  const token = asString(obj.csrf_token, "$.csrf_token");
  if (!isSafeCsrfToken(token)) fail("invalid CSRF token", "$.csrf_token");
  return { authenticated: true, principal: asId(obj.principal, "$.principal"), csrf_token: token };
}

export function validateAuthStatus(value: unknown): AuthStatus {
  const { enrolled, ...session } = asObject(value, "$");
  const hasOwner = asBoolean(enrolled, "$.enrolled");
  if (session.authenticated === false) {
    checkKeys(session, "$", ["authenticated"]);
    return { authenticated: false, enrolled: hasOwner };
  }
  return { ...validateAuthSession(session), enrolled: hasOwner };
}

export function validateLogout(value: unknown): void {
  // The Space clears the cookie with 204; local returns JSON.
  if (value === undefined) return;
  const obj = asObject(value, "$");
  checkKeys(obj, "$", ["authenticated"]);
  if (obj.authenticated !== false) fail("expected sign-out", "$.authenticated");
}

export function validateSessionRevocation(value: unknown): number {
  const obj = asObject(value, "$");
  checkKeys(obj, "$", ["authenticated", "revoked"]);
  if (obj.authenticated !== false) fail("expected sign-out", "$.authenticated");
  return asInt(obj.revoked, "$.revoked", 0);
}

function challengeOptions(value: unknown): Obj {
  const challenge = asObject(value, "$.challenge");
  const options = asObject(challenge.publicKey, "$.challenge.publicKey");
  asNonEmptyString(options.challenge, "$.challenge.publicKey.challenge");
  for (const name of ["excludeCredentials", "allowCredentials"]) {
    if (options[name] === undefined) continue;
    const path = `$.challenge.publicKey.${name}`;
    for (const item of asArray(options[name], path)) {
      asNonEmptyString(asObject(item, path).id, `${path}.id`);
    }
  }
  // WebAuthn options (including browser extensions) belong to the browser,
  // not the v1 envelope. Preserve them when decoding binary members.
  return options;
}

export function validateRegistrationStart(value: unknown) {
  const obj = asObject(value, "$");
  checkKeys(obj, "$", ["ceremony_id", "challenge"]);
  const options = challengeOptions(obj.challenge);
  const user = asObject(options.user, "$.challenge.publicKey.user");
  asNonEmptyString(user.id, "$.challenge.publicKey.user.id");
  asObject(options.rp, "$.challenge.publicKey.rp");
  asArray(options.pubKeyCredParams, "$.challenge.publicKey.pubKeyCredParams");
  return {
    ceremony_id: asId(obj.ceremony_id, "$.ceremony_id"),
    publicKey: options as unknown as PublicKeyCredentialCreationOptionsJSON,
  };
}

export function validateLoginStart(value: unknown) {
  const obj = asObject(value, "$");
  checkKeys(obj, "$", ["login_id", "challenge"]);
  return {
    login_id: asId(obj.login_id, "$.login_id"),
    publicKey: challengeOptions(obj.challenge) as unknown as PublicKeyCredentialRequestOptionsJSON,
  };
}

export function validateSessionResponse(value: unknown, path = "$"): SessionResponse {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["features"]);
  return {
    features: asNonEmptyUniqueStrings(obj.features, `${path}.features`),
  };
}

export function validateSnapshotResponse(
  value: unknown,
  path = "$",
): SnapshotResponse {
  const obj = asObject(value, path);
  checkKeys(obj, path, [
    "epoch",
    "revision",
    "areas",
    "devices",
    "descriptors",
    "observations",
  ]);
  const areas = asArray(obj.areas, `${path}.areas`).map((item, index) =>
    validateArea(item, `${path}.areas[${index}]`),
  );
  const devices = asArray(obj.devices, `${path}.devices`).map((item, index) =>
    validateDevice(item, `${path}.devices[${index}]`),
  );
  const descriptors = asArray(obj.descriptors, `${path}.descriptors`).map(
    (item, index) => validateDescriptor(item, `${path}.descriptors[${index}]`),
  );
  const observations = asArray(obj.observations, `${path}.observations`).map(
    (item, index) => validateObservation(item, `${path}.observations[${index}]`),
  );
  return {
    epoch: asId(obj.epoch, `${path}.epoch`),
    revision: asRevision(obj.revision, `${path}.revision`),
    areas,
    devices,
    descriptors,
    observations,
  };
}

export function validateCommandRequest(
  value: unknown,
  path = "$",
): CommandRequest {
  const obj = asObject(value, path);
  checkKeys(obj, path, [
    "v",
    "command_id",
    "target",
    "value",
    "expected_epoch",
    "expected_revision",
  ]);
  if (asInt(obj.v, `${path}.v`) !== 1) {
    fail("unsupported protocol version", `${path}.v`);
  }
  return {
    v: 1,
    command_id: asId(obj.command_id, `${path}.command_id`),
    target: asId(obj.target, `${path}.target`),
    value: asValue(obj.value, `${path}.value`),
    expected_epoch: asId(obj.expected_epoch, `${path}.expected_epoch`),
    expected_revision: asRevision(
      obj.expected_revision,
      `${path}.expected_revision`,
    ),
  };
}

export function validateCommandResponse(
  value: unknown,
  path = "$",
): CommandResponse {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["command_id", "status"]);
  return {
    command_id: asId(obj.command_id, `${path}.command_id`),
    status: asEnum(obj.status, COMMAND_STATUSES, `${path}.status`),
  };
}

export function validateHistoryQuery(value: unknown, path = "$"): HistoryQuery {
  const obj = asObject(value, path);
  checkKeys(
    obj,
    path,
    ["capability", "start_utc_ms", "end_utc_ms", "resolution"],
    ["cursor"],
  );
  const query: HistoryQuery = {
    capability: asId(obj.capability, `${path}.capability`),
    start_utc_ms: asTimestamp(obj.start_utc_ms, `${path}.start_utc_ms`),
    end_utc_ms: asTimestamp(obj.end_utc_ms, `${path}.end_utc_ms`),
    resolution: asNonEmptyString(obj.resolution, `${path}.resolution`),
  };
  if (obj.cursor !== undefined) {
    query.cursor = asId(obj.cursor, `${path}.cursor`);
  }
  return query;
}

export function validateHistoryRow(value: unknown, path = "$"): HistoryRow {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["value", "quality", "ts_utc_ms"]);
  return {
    value: asValue(obj.value, `${path}.value`),
    quality: asQuality(obj.quality, `${path}.quality`),
    ts_utc_ms: asTimestamp(obj.ts_utc_ms, `${path}.ts_utc_ms`),
  };
}

export function validateHistoryResponse(
  value: unknown,
  path = "$",
): HistoryResponse {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["capability", "resolution", "cursor", "rows"]);
  const rows = asArray(obj.rows, `${path}.rows`).map((item, index) =>
    validateHistoryRow(item, `${path}.rows[${index}]`),
  );
  if (rows.length > MAX_HISTORY_ROWS) {
    fail(`history response exceeds ${MAX_HISTORY_ROWS} rows`, `${path}.rows`);
  }
  const cursor =
    obj.cursor === null ? null : asId(obj.cursor, `${path}.cursor`);
  return {
    capability: asId(obj.capability, `${path}.capability`),
    resolution: asNonEmptyString(obj.resolution, `${path}.resolution`),
    cursor,
    rows,
  };
}

export function validateCandidate(value: unknown, path = "$"): Candidate {
  const obj = asObject(value, path);
  checkKeys(
    obj,
    path,
    [
      "id",
      "integration",
      "transport",
      "service_type",
      "instance_name",
      "addresses",
      "expires_mono_ms",
    ],
    ["interface", "port", "attributes", "integrations", "driver_selection_required"],
  );
  const addresses = asArray(obj.addresses, `${path}.addresses`).map(
    (item, index) => asNonEmptyString(item, `${path}.addresses[${index}]`),
  );
  const candidate: Candidate = {
    id: asId(obj.id, `${path}.id`),
    integration: asIdString(obj.integration, `${path}.integration`),
    transport: asEnum(obj.transport, TRANSPORTS, `${path}.transport`),
    service_type: asNonEmptyString(obj.service_type, `${path}.service_type`),
    instance_name: asNonEmptyString(obj.instance_name, `${path}.instance_name`),
    addresses,
    expires_mono_ms: asTimestamp(obj.expires_mono_ms, `${path}.expires_mono_ms`),
  };
  if (obj.integrations !== undefined || obj.driver_selection_required !== undefined) {
    const ids = asNonEmptyUniqueStrings(obj.integrations, `${path}.integrations`);
    if (
      candidate.transport !== "ble" || obj.driver_selection_required !== true ||
      ids.length < 2 || ids.length > 8 || ids[0] !== candidate.integration ||
      !ids.every((id) => INTEGRATION_PATTERN.test(id))
    ) {
      fail("invalid BLE driver choices", `${path}.integrations`);
    }
    candidate.integrations = ids;
    candidate.driver_selection_required = true;
  }
  if (obj.interface !== undefined) {
    candidate.interface = asNonEmptyString(obj.interface, `${path}.interface`);
  }
  if (obj.port !== undefined) {
    candidate.port = asInt(obj.port, `${path}.port`, 1, 65535);
  }
  if (obj.attributes !== undefined) {
    const attrs = asObject(obj.attributes, `${path}.attributes`);
    const result: Record<string, string> = {};
    for (const [key, attr] of Object.entries(attrs)) {
      result[key] = asString(attr, `${path}.attributes.${key}`);
    }
    candidate.attributes = result;
  }
  return candidate;
}

const LOCATOR_FIELDS = ["key", "interface", "address", "port"];

function locatorTuple(obj: Obj, path: string): LocatorConfirmRequest {
  const key = asId(obj.key, `${path}.key`);
  if (key.length > 1024 || !/^([0-9a-f]{2})+$/.test(key)) {
    fail("invalid pending locator key", `${path}.key`);
  }
  return {
    key,
    interface: asId(obj.interface, `${path}.interface`),
    address: asId(obj.address, `${path}.address`),
    port: asInt(obj.port, `${path}.port`, 1, 65535),
  };
}

export function validateLocatorConfirmRequest(value: unknown, path = "$"): LocatorConfirmRequest {
  const obj = asObject(value, path);
  checkKeys(obj, path, LOCATOR_FIELDS);
  return locatorTuple(obj, path);
}

export function validateLocatorConfirmResponse(value: unknown, path = "$"): LocatorConfirmResponse {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["confirmed"]);
  if (obj.confirmed !== true) fail("expected confirmation", `${path}.confirmed`);
  return { confirmed: true };
}

function validatePendingLocator(value: unknown, path: string): PendingLocator {
  const obj = asObject(value, path);
  checkKeys(obj, path, [
    ...LOCATOR_FIELDS, "integration", "identity", "instance_id", "service_type", "expires_mono_ms",
  ]);
  const instance_id = asId(obj.instance_id, `${path}.instance_id`);
  if (!/^[0-9a-f]{32}$/.test(instance_id)) fail("invalid instance ID", `${path}.instance_id`);
  return {
    ...locatorTuple(obj, path),
    instance_id,
    integration: asIdString(obj.integration, `${path}.integration`),
    identity: asId(obj.identity, `${path}.identity`),
    service_type: asId(obj.service_type, `${path}.service_type`),
    expires_mono_ms: asTimestamp(obj.expires_mono_ms, `${path}.expires_mono_ms`),
  };
}

export function validateDiscoveryResponse(
  value: unknown,
  path = "$",
): DiscoveryResponse {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["candidates", "ignored"], ["pending_locators"]);
  const response: DiscoveryResponse = {
    candidates: asArray(obj.candidates, `${path}.candidates`).map(
      (item, index) => validateCandidate(item, `${path}.candidates[${index}]`),
    ),
    ignored: asArray(obj.ignored, `${path}.ignored`).map(
      (item, index) => validateCandidate(item, `${path}.ignored[${index}]`),
    ),
  };
  if (obj.pending_locators !== undefined) {
    response.pending_locators = asArray(obj.pending_locators, `${path}.pending_locators`).map(
      (item, index) => validatePendingLocator(item, `${path}.pending_locators[${index}]`),
    );
  }
  return response;
}

export function validateDiscoveryScanRequest(
  value: unknown,
  path = "$",
): Record<string, never> {
  const obj = asObject(value, path);
  checkKeys(obj, path, []);
  return {};
}

export function validateDiscoveryScanResponse(
  value: unknown,
  path = "$",
): DiscoveryScanResponse {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["scan_id"]);
  return { scan_id: asId(obj.scan_id, `${path}.scan_id`) };
}

export function validateSetupRequest(value: unknown, path = "$"): SetupRequest {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["integration", "candidate_id"]);
  return {
    integration: asIdString(obj.integration, `${path}.integration`),
    candidate_id: asId(obj.candidate_id, `${path}.candidate_id`),
  };
}

function validateSetupFormField(value: unknown, path = "$"): SetupFormField {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["name", "kind"], ["required", "label", "options"]);
  const field: SetupFormField = {
    name: asId(obj.name, `${path}.name`),
    kind: asEnum(obj.kind, FORM_FIELD_KINDS, `${path}.kind`),
  };
  if (obj.required !== undefined) {
    field.required = asBoolean(obj.required, `${path}.required`);
  }
  if (obj.label !== undefined) {
    field.label = asNonEmptyString(obj.label, `${path}.label`);
  }
  if (field.kind === "enum" || obj.options !== undefined) {
    const options = asArray(obj.options, `${path}.options`);
    if (options.length === 0) {
      fail("options must not be empty", `${path}.options`);
    }
    const seen = new Set<string>();
    field.options = options.map((item, index) => {
      const optionPath = `${path}.options[${index}]`;
      const option = asObject(item, optionPath);
      checkKeys(option, optionPath, ["value", "label"]);
      const value = asNonEmptyString(option.value, `${optionPath}.value`);
      if (seen.has(value)) {
        fail("duplicate option value", optionPath);
      }
      seen.add(value);
      return { value, label: asNonEmptyString(option.label, `${optionPath}.label`) };
    });
  }
  return field;
}

export function validateSetupStep(value: unknown, path = "$"): SetupStep {
  const obj = asObject(value, path);
  const type = asNonEmptyString(obj.type, `${path}.type`);
  switch (type) {
    case "information":
    case "physical_button": {
      checkKeys(obj, path, ["type", "step_token", "text"]);
      return {
        type,
        step_token: asId(obj.step_token, `${path}.step_token`),
        text: asNonEmptyString(obj.text, `${path}.text`),
      };
    }
    case "typed_form": {
      checkKeys(obj, path, ["type", "step_token", "fields"]);
      const rawFields = asArray(obj.fields, `${path}.fields`);
      if (rawFields.length < 1 || rawFields.length > 64) {
        fail("fields must contain between 1 and 64 entries", `${path}.fields`);
      }
      return {
        type,
        step_token: asId(obj.step_token, `${path}.step_token`),
        fields: rawFields.map((item, index) =>
          validateSetupFormField(item, `${path}.fields[${index}]`),
        ),
      };
    }
    case "selection": {
      checkKeys(obj, path, ["type", "step_token", "options"]);
      const rawOptions = asArray(obj.options, `${path}.options`);
      if (rawOptions.length < 1 || rawOptions.length > 64) {
        fail("options must contain between 1 and 64 entries", `${path}.options`);
      }
      const seen = new Set<string>();
      const options = rawOptions.map((item, index) => {
        const optionPath = `${path}.options[${index}]`;
        const option = asObject(item, optionPath);
        checkKeys(option, optionPath, ["id", "label"]);
        const id = asId(option.id, `${optionPath}.id`);
        const label = asNonEmptyString(option.label, `${optionPath}.label`);
        if (seen.has(id)) {
          fail("duplicate option id", optionPath);
        }
        seen.add(id);
        return { id, label };
      });
      return {
        type,
        step_token: asId(obj.step_token, `${path}.step_token`),
        options,
      };
    }
    case "completion": {
      checkKeys(obj, path, ["type", "step_token", "instance_id"]);
      return {
        type,
        step_token: asId(obj.step_token, `${path}.step_token`),
        instance_id: asId(obj.instance_id, `${path}.instance_id`),
      };
    }
    case "recoverable_failure": {
      checkKeys(obj, path, ["type", "step_token", "message", "retryable"]);
      return {
        type,
        step_token: asId(obj.step_token, `${path}.step_token`),
        message: asNonEmptyString(obj.message, `${path}.message`),
        retryable: asBoolean(obj.retryable, `${path}.retryable`),
      };
    }
    default:
      return fail(`unknown setup step type '${type}'`, `${path}.type`);
  }
}

export function validateSetupResponse(value: unknown, path = "$"): SetupResponse {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["setup_id", "step"]);
  return {
    setup_id: asId(obj.setup_id, `${path}.setup_id`),
    step: validateSetupStep(obj.step, `${path}.step`),
  };
}

export function validateSetupCancelResponse(
  value: unknown,
  path = "$",
): SetupCancelResponse {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["setup_id", "cancelled"]);
  const cancelled = asBoolean(obj.cancelled, `${path}.cancelled`);
  if (!cancelled) {
    fail("cancelled must be true", `${path}.cancelled`);
  }
  return {
    setup_id: asId(obj.setup_id, `${path}.setup_id`),
    cancelled: true,
  };
}

export function validateSetupInput(value: unknown, path = "$"): SetupInput {
  const obj = asObject(value, path);
  const type = asNonEmptyString(obj.type, `${path}.type`);
  switch (type) {
    case "confirmation": {
      checkKeys(obj, path, ["type", "confirmed"]);
      return {
        type,
        confirmed: asBoolean(obj.confirmed, `${path}.confirmed`),
      };
    }
    case "fields": {
      checkKeys(obj, path, ["type", "values"]);
      const rawValues = asObject(obj.values, `${path}.values`);
      const values: Record<string, string | boolean> = {};
      for (const [key, item] of Object.entries(rawValues)) {
        if (typeof item === "string") {
          values[key] = item;
        } else if (typeof item === "boolean") {
          values[key] = item;
        } else {
          fail("field value must be a string or boolean", `${path}.values.${key}`);
        }
      }
      return { type, values };
    }
    case "retry":
    case "cancel": {
      checkKeys(obj, path, ["type"]);
      return { type };
    }
    default:
      return fail(`unknown setup input type '${type}'`, `${path}.type`);
  }
}

export function validateSetupStepRequest(
  value: unknown,
  path = "$",
): SetupStepRequest {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["step_token", "input"]);
  return {
    step_token: asId(obj.step_token, `${path}.step_token`),
    input: validateSetupInput(obj.input, `${path}.input`),
  };
}

export function validateIgnoreRequest(
  value: unknown,
  path = "$",
): IgnoreRequest {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["ignored"]);
  return { ignored: asBoolean(obj.ignored, `${path}.ignored`) };
}

export function validateIgnoreResponse(
  value: unknown,
  path = "$",
): IgnoreResponse {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["candidate_id", "ignored"]);
  return {
    candidate_id: asId(obj.candidate_id, `${path}.candidate_id`),
    ignored: asBoolean(obj.ignored, `${path}.ignored`),
  };
}

export function validateInstance(value: unknown, path = "$"): Instance {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["id", "integration", "enabled", "status"], [
    "name",
    "area_id",
  ]);
  const instance: Instance = {
    id: asId(obj.id, `${path}.id`),
    integration: asIdString(obj.integration, `${path}.integration`),
    enabled: asBoolean(obj.enabled, `${path}.enabled`),
    status: asEnum(obj.status, INSTANCE_STATUSES, `${path}.status`),
  };
  if (obj.name !== undefined) {
    instance.name = asNonEmptyString(obj.name, `${path}.name`);
  }
  if (obj.area_id !== undefined) {
    instance.area_id = asId(obj.area_id, `${path}.area_id`);
  }
  return instance;
}

export function validateInstancesResponse(
  value: unknown,
  path = "$",
): InstancesResponse {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["instances"]);
  return {
    instances: asArray(obj.instances, `${path}.instances`).map((item, index) =>
      validateInstance(item, `${path}.instances[${index}]`),
    ),
  };
}

export function validateInstanceResponse(
  value: unknown,
  path = "$",
): InstanceResponse {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["instance"]);
  return { instance: validateInstance(obj.instance, `${path}.instance`) };
}

export function validateInstancePatchRequest(
  value: unknown,
  path = "$",
): InstancePatchRequest {
  const obj = asObject(value, path);
  checkKeys(obj, path, [], [
    "area_id",
    "enabled",
    "request_reauthentication",
  ]);
  const keys = Object.keys(obj);
  if (keys.length === 0) {
    fail("instance patch must contain at least one field", path);
  }
  const patch: InstancePatchRequest = {};
  if (obj.area_id !== undefined) {
    patch.area_id =
      obj.area_id === null ? null : asId(obj.area_id, `${path}.area_id`);
  }
  if (obj.enabled !== undefined) {
    patch.enabled = asBoolean(obj.enabled, `${path}.enabled`);
  }
  if (obj.request_reauthentication !== undefined) {
    patch.request_reauthentication = asBoolean(
      obj.request_reauthentication,
      `${path}.request_reauthentication`,
    );
  }
  return patch;
}

function asRuleId(value: unknown, path: string): string {
  const text = asNonEmptyString(value, path);
  if (text.length > MAX_RULE_ID_LENGTH || !RULE_ID_PATTERN.test(text)) {
    fail("invalid rule identifier", path);
  }
  return text;
}

function asRuleValue(value: unknown, path: string): ApiValue {
  const parsed = asValue(value, path);
  if (
    typeof parsed === "string" &&
    Array.from(parsed).length > MAX_RULE_VALUE_STRING_LENGTH
  ) {
    fail("value string exceeds 64 characters", path);
  }
  return parsed;
}

function asRuleTime(value: unknown, path: string): string {
  const text = asNonEmptyString(value, path);
  if (!RULE_TIME_PATTERN.test(text)) {
    fail("time must be strict HH:MM", path);
  }
  return text;
}

function asRuleDays(value: unknown, path: string): string[] {
  const items = asArray(value, path).map((item, index) =>
    asEnum(item, RULE_WEEKDAYS, `${path}[${index}]`),
  );
  if (items.length < 1 || items.length > RULE_WEEKDAYS.length) {
    fail("days must contain between 1 and 7 entries", path);
  }
  if (new Set(items).size !== items.length) {
    fail("days must be unique", path);
  }
  return items as string[];
}

function asRuleTimezone(value: unknown, path: string): "Europe/Paris" {
  const text = asNonEmptyString(value, path);
  if (text !== "Europe/Paris") {
    fail("unsupported timezone", path);
  }
  return text;
}

function validateSchedule(value: unknown, path: string): RuleSchedule {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["time"], ["days", "timezone"]);
  const schedule: RuleSchedule = {
    time: asRuleTime(obj.time, `${path}.time`),
  };
  if (Object.prototype.hasOwnProperty.call(obj, "days")) {
    schedule.days = asRuleDays(obj.days, `${path}.days`);
  }
  if (Object.prototype.hasOwnProperty.call(obj, "timezone")) {
    schedule.timezone = asRuleTimezone(
      obj.timezone,
      `${path}.timezone`,
    );
  }
  return schedule;
}

function validateWindow(value: unknown, path: string): RuleWindow {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["start", "end"], ["days", "timezone"]);
  const start = asRuleTime(obj.start, `${path}.start`);
  const end = asRuleTime(obj.end, `${path}.end`);
  if (start === end) {
    fail("time window start and end must differ", path);
  }
  const window: RuleWindow = { start, end };
  if (Object.prototype.hasOwnProperty.call(obj, "days")) {
    window.days = asRuleDays(obj.days, `${path}.days`);
  }
  if (Object.prototype.hasOwnProperty.call(obj, "timezone")) {
    window.timezone = asRuleTimezone(obj.timezone, `${path}.timezone`);
  }
  return window;
}

function validateTrigger(
  value: unknown,
  path = "$",
  allowSchedule = true,
): RuleTrigger {
  const obj = asObject(value, path);
  if (Object.prototype.hasOwnProperty.call(obj, "schedule")) {
    if (!allowSchedule) {
      fail("schedule trigger is not allowed", path);
    }
    checkKeys(obj, path, ["schedule"]);
    return {
      schedule: validateSchedule(obj.schedule, `${path}.schedule`),
    };
  }
  const hasBecomes = Object.prototype.hasOwnProperty.call(obj, "becomes");
  const hasEquals = Object.prototype.hasOwnProperty.call(obj, "equals");
  if (hasBecomes === hasEquals) {
    return fail("trigger must define exactly one of becomes or equals", path);
  }
  const operator = hasBecomes ? "becomes" : "equals";
  const hasForSeconds = Object.prototype.hasOwnProperty.call(obj, "for_s");
  checkKeys(obj, path, ["cap", operator], hasForSeconds ? ["for_s"] : []);
  const cap = asRuleId(obj.cap, `${path}.cap`);
  const observed = asRuleValue(obj[operator], `${path}.${operator}`);
  if (hasForSeconds) {
    const for_s = asInt(obj.for_s, `${path}.for_s`, 1, MAX_RULE_FOR_S);
    return hasBecomes
      ? { cap, becomes: observed, for_s }
      : { cap, equals: observed, for_s };
  }
  return hasBecomes
    ? { cap, becomes: observed }
    : { cap, equals: observed };
}

function validateCondition(value: unknown, path = "$"): RuleCondition {
  const obj = asObject(value, path);
  if (Object.prototype.hasOwnProperty.call(obj, "window")) {
    checkKeys(obj, path, ["window"]);
    return { window: validateWindow(obj.window, `${path}.window`) };
  }
  const comparators = ["equals", "lt", "lte", "gt", "gte"];
  const present = comparators.filter((key) =>
    Object.prototype.hasOwnProperty.call(obj, key),
  );
  if (present.length !== 1) {
    return fail("condition must contain exactly one comparator", path);
  }
  const comparator = present[0] as (typeof comparators)[number];
  checkKeys(obj, path, ["cap", comparator]);
  const condition: Record<string, unknown> = {
    cap: asRuleId(obj.cap, `${path}.cap`),
  };
  condition[comparator] = asRuleValue(obj[comparator], `${path}.${comparator}`);
  return condition as unknown as RuleCondition;
}

function validateAction(
  value: unknown,
  path = "$",
  allowTimer = true,
): RuleAction {
  const obj = asObject(value, path);
  if (Object.prototype.hasOwnProperty.call(obj, "scene")) {
    checkKeys(obj, path, ["scene"]);
    return { scene: asRuleId(obj.scene, `${path}.scene`) };
  }
  if (Object.prototype.hasOwnProperty.call(obj, "timer")) {
    if (!allowTimer) {
      fail("nested timer actions are not allowed", path);
    }
    checkKeys(obj, path, ["timer"]);
    const timer = asObject(obj.timer, `${path}.timer`);
    checkKeys(timer, `${path}.timer`, ["name", "after_s", "then"]);
    return {
      timer: {
        name: asRuleId(timer.name, `${path}.timer.name`),
        after_s: asInt(timer.after_s, `${path}.timer.after_s`, 1, MAX_RULE_FOR_S),
        then: validateActions(timer.then, `${path}.timer.then`, false) as RuleNestAction[],
      },
    };
  }
  checkKeys(obj, path, ["cap", "set"]);
  return {
    cap: asRuleId(obj.cap, `${path}.cap`),
    set: asRuleValue(obj.set, `${path}.set`),
  };
}

function validateActions(
  value: unknown,
  path = "$",
  allowTimer = true,
): RuleAction[] {
  const items = asArray(value, path);
  if (items.length < 1 || items.length > MAX_RULE_ACTIONS) {
    fail("actions must contain between 1 and 64 entries", path);
  }
  return items.map((item, index) =>
    validateAction(item, `${path}[${index}]`, allowTimer),
  );
}


export function validateRule(value: unknown, path = "$"): Rule {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["v", "id", "when", "then"], ["if", "release"]);
  if (asInt(obj.v, `${path}.v`) !== 1) {
    fail("unsupported rule version", `${path}.v`);
  }
  const rule: Rule = {
    v: 1,
    id: asRuleId(obj.id, `${path}.id`),
    when: validateTrigger(obj.when, `${path}.when`),
    then: validateActions(obj.then, `${path}.then`, true),
  };
  if (obj.if !== undefined) {
    const conditions = asArray(obj.if, `${path}.if`);
    if (conditions.length < 1 || conditions.length > MAX_RULE_CONDITIONS) {
      fail("if must contain between 1 and 64 conditions", `${path}.if`);
    }
    rule.if = conditions.map((item, index) =>
      validateCondition(item, `${path}.if[${index}]`),
    );
  }
  if (obj.release !== undefined) {
    const release = asObject(obj.release, `${path}.release`);
    checkKeys(release, `${path}.release`, ["when", "then"]);
    rule.release = {
      when: validateTrigger(release.when, `${path}.release.when`, false) as RuleReleaseTrigger,
      then: validateActions(release.then, `${path}.release.then`, false) as RuleNestAction[],
    };
  }
  return rule;
}

export function validateRulesResponse(
  value: unknown,
  path = "$",
): RulesResponse {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["rules", "revisions"]);
  const rules = asArray(obj.rules, `${path}.rules`).map((item, index) =>
    validateRule(item, `${path}.rules[${index}]`),
  );
  const raw = asObject(obj.revisions, `${path}.revisions`);
  const revisions: Record<string, string> = {};
  for (const { id } of rules) {
    if (Object.prototype.hasOwnProperty.call(revisions, id)) {
      fail("duplicate rule id", `${path}.rules`);
    }
    revisions[id] = asRevision(raw[id], `${path}.revisions.${id}`);
  }
  if (Object.keys(raw).length !== rules.length) {
    fail("unexpected rule revision", `${path}.revisions`);
  }
  return { rules, revisions };
}

export function validateRulePutRequest(
  value: unknown,
  path = "$",
): RulePutRequest {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["expected_revision", "rule"]);
  return {
    expected_revision: asRevision(
      obj.expected_revision,
      `${path}.expected_revision`,
    ),
    rule: validateRule(obj.rule, `${path}.rule`),
  };
}

export function validateRulePutResponse(
  value: unknown,
  path = "$",
): RulePutResponse {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["rule", "revision"]);
  return {
    rule: validateRule(obj.rule, `${path}.rule`),
    revision: asRevision(obj.revision, `${path}.revision`),
  };
}

export function validateRuleDeleteRequest(
  value: unknown,
  path = "$",
): RuleDeleteRequest {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["expected_revision"]);
  return {
    expected_revision: asRevision(
      obj.expected_revision,
      `${path}.expected_revision`,
    ),
  };
}

export function validateRuleDeleteResponse(
  value: unknown,
  path = "$",
): RuleDeleteResponse {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["id", "deleted"]);
  const deleted = asBoolean(obj.deleted, `${path}.deleted`);
  if (!deleted) {
    fail("deleted must be true", `${path}.deleted`);
  }
  return { id: asId(obj.id, `${path}.id`), deleted: true };
}

export function validateDeltaChange(value: unknown, path = "$"): DeltaChange {
  const obj = asObject(value, path);
  const type = asNonEmptyString(obj.type, `${path}.type`);
  if (type === "observation") {
    checkKeys(
      obj,
      path,
      ["type", "target", "device_id", "value", "quality", "observed_utc_ms", "revision"],
      ["desired", "pending_command_id"],
    );
    const change: DeltaChange = {
      type: "observation",
      target: asId(obj.target, `${path}.target`),
      device_id: asId(obj.device_id, `${path}.device_id`),
      value: asValue(obj.value, `${path}.value`),
      quality: asQuality(obj.quality, `${path}.quality`),
      observed_utc_ms: asTimestamp(
        obj.observed_utc_ms,
        `${path}.observed_utc_ms`,
      ),
      revision: asRevision(obj.revision, `${path}.revision`),
    };
    if (obj.desired !== undefined) {
      change.desired = asValue(obj.desired, `${path}.desired`);
    }
    if (obj.pending_command_id !== undefined) {
      change.pending_command_id = asId(
        obj.pending_command_id,
        `${path}.pending_command_id`,
      );
    }
    return change;
  }
  if (type === "availability") {
    checkKeys(obj, path, ["type", "device_id", "available"]);
    return {
      type: "availability",
      device_id: asId(obj.device_id, `${path}.device_id`),
      available: asBoolean(obj.available, `${path}.available`),
    };
  }
  return fail(`unknown delta change type '${type}'`, `${path}.type`);
}

export function validateDeltaEvent(value: unknown, path = "$"): DeltaEvent {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["type", "event_id", "epoch", "revision", "changes"]);
  if (obj.type !== "delta") {
    fail("type must be 'delta'", `${path}.type`);
  }
  const changes = asArray(obj.changes, `${path}.changes`);
  if (changes.length < 1) {
    fail("delta changes must not be empty", `${path}.changes`);
  }
  return {
    type: "delta",
    event_id: asId(obj.event_id, `${path}.event_id`),
    epoch: asId(obj.epoch, `${path}.epoch`),
    revision: asRevision(obj.revision, `${path}.revision`),
    changes: changes.map((item, index) =>
      validateDeltaChange(item, `${path}.changes[${index}]`),
    ),
  };
}

export function validateCommandResultEvent(
  value: unknown,
  path = "$",
): CommandResultEvent {
  const obj = asObject(value, path);
  checkKeys(obj, path, [
    "type",
    "event_id",
    "epoch",
    "revision",
    "command_id",
    "status",
  ]);
  if (obj.type !== "command_result") {
    fail("type must be 'command_result'", `${path}.type`);
  }
  return {
    type: "command_result",
    event_id: asId(obj.event_id, `${path}.event_id`),
    epoch: asId(obj.epoch, `${path}.epoch`),
    revision: asRevision(obj.revision, `${path}.revision`),
    command_id: asId(obj.command_id, `${path}.command_id`),
    status: asEnum(obj.status, COMMAND_STATUSES, `${path}.status`),
  };
}

export function validateAvailabilityEvent(
  value: unknown,
  path = "$",
): AvailabilityEvent {
  const obj = asObject(value, path);
  checkKeys(obj, path, [
    "type",
    "event_id",
    "epoch",
    "revision",
    "device_id",
    "available",
  ]);
  if (obj.type !== "availability") {
    fail("type must be 'availability'", `${path}.type`);
  }
  return {
    type: "availability",
    event_id: asId(obj.event_id, `${path}.event_id`),
    epoch: asId(obj.epoch, `${path}.epoch`),
    revision: asRevision(obj.revision, `${path}.revision`),
    device_id: asId(obj.device_id, `${path}.device_id`),
    available: asBoolean(obj.available, `${path}.available`),
  };
}

export function validateSseEvent(value: unknown, path = "$"): SseEvent {
  const obj = asObject(value, path);
  const type = asNonEmptyString(obj.type, `${path}.type`);
  switch (type) {
    case "delta":
      return validateDeltaEvent(obj, path);
    case "command_result":
      return validateCommandResultEvent(obj, path);
    case "availability":
      return validateAvailabilityEvent(obj, path);
    case "resync":
      checkKeys(obj, path, ["type", "event_id", "epoch", "revision"]);
      return {
        type,
        event_id: asId(obj.event_id, `${path}.event_id`),
        epoch: asId(obj.epoch, `${path}.epoch`),
        revision: asRevision(obj.revision, `${path}.revision`),
      };
    default:
      return fail(`unknown SSE event type '${type}'`, `${path}.type`);
  }
}

export function validateApiErrorBody(value: unknown, path = "$"): ApiErrorBody {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["code", "request_id", "message", "retryable"]);
  return {
    code: asNonEmptyString(obj.code, `${path}.code`),
    request_id: asId(obj.request_id, `${path}.request_id`),
    message: asNonEmptyString(obj.message, `${path}.message`),
    retryable: asBoolean(obj.retryable, `${path}.retryable`),
  };
}

function asRemoteHex32(value: unknown, path: string): string {
  const text = asNonEmptyString(value, path);
  if (!/^[0-9a-f]{32}$/.test(text)) {
    fail("expected 32 lowercase hexadecimal characters", path);
  }
  return text;
}

function asRemoteId(value: unknown, path: string): string {
  const text = asNonEmptyString(value, path);
  if (
    text.length > MAX_REMOTE_ID_LENGTH ||
    !REMOTE_TARGET_PATTERN.test(text) ||
    /[\x00-\x1f\x7f]/.test(text)
  ) {
    fail("invalid remote identifier", path);
  }
  return text;
}

function asRemoteCredentialId(value: unknown, path: string): string {
  const text = asNonEmptyString(value, path);
  if (
    text.length > MAX_REMOTE_CREDENTIAL_LENGTH ||
    (!REMOTE_BASE64URL_PATTERN.test(text) && !REMOTE_BASE64_PATTERN.test(text))
  ) {
    fail("invalid remote credential identifier", path);
  }
  return text;
}

function asRemoteTarget(value: unknown, path: string): string {
  const target = asRemoteId(value, path);
  const lower = target.toLowerCase();
  for (const token of REMOTE_FORBIDDEN_TARGET_TOKENS) {
    if (lower.includes(token)) {
      fail("remote target is not allowed", path);
    }
  }
  return target;
}

function asRemoteOrigin(value: unknown, path: string): string {
  const text = asNonEmptyString(value, path);
  if (text.length > MAX_REMOTE_ORIGIN_LENGTH || !REMOTE_ORIGIN_PATTERN.test(text)) {
    fail("remote origin must be an HTTPS origin without path, query or fragment", path);
  }
  return text;
}

function asRemoteRpId(value: unknown, path: string): string {
  const text = asNonEmptyString(value, path);
  if (text.length > MAX_REMOTE_RP_ID_LENGTH || !REMOTE_RP_ID_PATTERN.test(text)) {
    fail("remote RP ID must be a bare hostname", path);
  }
  return text;
}

export function validateRemoteChallengeBase64(value: unknown, path = "$"): string {
  const text = asNonEmptyString(value, path);
  // The final sextet of 32 bytes has two zero padding bits.
  if (!/^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/.test(text)) {
    fail("expected a 32-byte challenge encoded as padded standard base64", path);
  }
  return text;
}

function asRemoteTimestamp(value: unknown, path: string): number {
  return asInt(value, path, 0, MAX_REMOTE_SAFE_INTEGER);
}

function asRemoteInteger(value: unknown, path: string): number {
  return asInt(value, path, 0, MAX_REMOTE_SAFE_INTEGER);
}

function asRemoteRgb(value: unknown, path: string): [number, number, number] {
  const values = asArray(value, path);
  if (values.length !== 3) {
    fail("RGB value must contain exactly three integers", path);
  }
  return [
    asInt(values[0], `${path}[0]`, 0, 255),
    asInt(values[1], `${path}[1]`, 0, 255),
    asInt(values[2], `${path}[2]`, 0, 255),
  ];
}

function asRemoteKind(value: unknown, path: string): RemoteTargetKind {
  return asEnum(value, REMOTE_TARGET_KINDS, path);
}

function asRemoteAllowedValues(
  value: unknown,
  path: string,
): ApiValue[] {
  const values = asArray(value, path);
  if (values.length === 0 || values.length > MAX_REMOTE_ALLOWED_VALUES) {
    fail("remote allowlist values must be bounded and non-empty", path);
  }
  const typed: ApiValue[] = [];
  let valueKind: "boolean" | "string" | "integer" | "rgb" | null = null;
  for (let index = 0; index < values.length; index += 1) {
    const item = values[index];
    const itemPath = `${path}[${index}]`;
    if (typeof item === "boolean") {
      valueKind ??= "boolean";
      if (valueKind !== "boolean") {
        fail("remote allowlist values must not mix types", itemPath);
      }
    } else if (typeof item === "string") {
      valueKind ??= "string";
      if (valueKind !== "string") {
        fail("remote allowlist values must not mix types", itemPath);
      }
      if (!REMOTE_CLIMATE_VALUES.includes(item)) {
        fail("remote string values must be approved HVAC heat or off", itemPath);
      }
    } else if (typeof item === "number") {
      valueKind ??= "integer";
      if (valueKind !== "integer") {
        fail("remote allowlist values must not mix types", itemPath);
      }
      asRemoteInteger(item, itemPath);
    } else if (Array.isArray(item)) {
      valueKind ??= "rgb";
      if (valueKind !== "rgb") {
        fail("remote allowlist values must not mix types", itemPath);
      }
      asRemoteRgb(item, itemPath);
    } else {
      fail("remote allowlist values must be boolean, approved string, integer or RGB", itemPath);
    }
    typed.push(asValue(item, itemPath));
  }
  // An inclusive [min, max] is an interval, not a set of distinct choices.
  if (valueKind === "integer" && typed.length === 2) {
    return typed;
  }
  const seen = new Set<string>();
  for (const item of typed) {
    const fingerprint = JSON.stringify(item);
    if (seen.has(fingerprint)) {
      fail("remote allowlist values must be unique", path);
    }
    seen.add(fingerprint);
  }
  return typed;
}

function asRemoteAllowedValuesForKind(
  value: unknown,
  kind: RemoteTargetKind,
  path: string,
): ApiValue[] {
  const values = asRemoteAllowedValues(value, path);
  if (kind === "climate_mode") {
    for (const item of values) {
      if (typeof item !== "string") {
        fail("climate_mode allowlist values must be approved symbols", path);
      }
    }
    return values;
  }
  if (kind === "power") {
    for (const item of values) {
      if (typeof item !== "boolean") {
        fail("power allowlist values must be booleans", path);
      }
    }
    return values;
  }
  if (kind === "rgb") {
    for (const item of values) {
      if (!Array.isArray(item) || item.length !== 3) {
        fail("rgb allowlist values must be RGB triples", path);
      }
    }
    return values;
  }
  if (
    kind === "brightness" ||
    kind === "color_temperature" ||
    kind === "target_temperature"
  ) {
    if (values.length !== 2) {
      fail(`${kind} allowlist values must be exactly [min, max]`, path);
    }
    const minimum = values[0];
    const maximum = values[1];
    if (
      typeof minimum !== "number" ||
      typeof maximum !== "number" ||
      minimum > maximum
    ) {
      fail(`${kind} allowlist values must be [min, max] with min <= max`, path);
    }
    return values;
  }
  return values;
}

function asRemoteWebAuthnAssertionResponse(
  value: unknown,
  path: string,
): RemoteWebAuthnAssertionResponse {
  const obj = asObject(value, path);
  checkKeys(
    obj,
    path,
    ["clientDataJSON", "authenticatorData", "signature"],
    ["userHandle"],
  );
  const response: RemoteWebAuthnAssertionResponse = {
    clientDataJSON: asNonEmptyString(obj.clientDataJSON, `${path}.clientDataJSON`),
    authenticatorData: asNonEmptyString(
      obj.authenticatorData,
      `${path}.authenticatorData`,
    ),
    signature: asNonEmptyString(obj.signature, `${path}.signature`),
  };
  if (response.clientDataJSON.length > MAX_REMOTE_ASSERTION_FIELD_LENGTH) {
    fail("WebAuthn clientDataJSON exceeds length limit", `${path}.clientDataJSON`);
  }
  if (response.authenticatorData.length > MAX_REMOTE_ASSERTION_FIELD_LENGTH) {
    fail("WebAuthn authenticatorData exceeds length limit", `${path}.authenticatorData`);
  }
  if (response.signature.length > MAX_REMOTE_ASSERTION_FIELD_LENGTH) {
    fail("WebAuthn signature exceeds length limit", `${path}.signature`);
  }
  if (obj.userHandle !== undefined && obj.userHandle !== null) {
    const userHandle = asNonEmptyString(obj.userHandle, `${path}.userHandle`);
    if (userHandle.length > MAX_REMOTE_ASSERTION_FIELD_LENGTH) {
      fail("WebAuthn userHandle exceeds length limit", `${path}.userHandle`);
    }
    response.userHandle = userHandle;
  }
  return response;
}

export function validateRemoteTargetStatus(
  value: unknown,
  path = "$",
): RemoteTargetStatus {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["target", "kind", "allowed_values"]);
  const kind = asRemoteKind(obj.kind, `${path}.kind`);
  return {
    target: asRemoteTarget(obj.target, `${path}.target`),
    kind,
    allowed_values: asRemoteAllowedValuesForKind(
      obj.allowed_values,
      kind,
      `${path}.allowed_values`,
    ),
  };
}

export function validateRemoteStatusResponse(
  value: unknown,
  path = "$",
): RemoteStatusResponse {
  const obj = asObject(value, path);
  checkKeys(obj, path, [
    "enabled",
    "kill_switch",
    "policy_version",
    "connector_connected",
    "targets",
    "grants",
  ]);
  const targets = asArray(obj.targets, `${path}.targets`);
  if (targets.length > MAX_REMOTE_TARGETS) {
    fail("too many remote targets", `${path}.targets`);
  }
  const grants = asArray(obj.grants, `${path}.grants`);
  if (grants.length > MAX_REMOTE_TARGETS * 4) {
    fail("too many remote grants", `${path}.grants`);
  }
  return {
    enabled: asBoolean(obj.enabled, `${path}.enabled`),
    kill_switch: asBoolean(obj.kill_switch, `${path}.kill_switch`),
    policy_version: asRemoteInteger(obj.policy_version, `${path}.policy_version`),
    connector_connected: asBoolean(
      obj.connector_connected,
      `${path}.connector_connected`,
    ),
    targets: targets.map((target, index) =>
      validateRemoteTargetStatus(target, `${path}.targets[${index}]`),
    ),
    grants: grants.map((grant, index) => {
      const grantPath = `${path}.grants[${index}]`;
      const grantObj = asObject(grant, grantPath);
      checkKeys(grantObj, grantPath, ["grant_id", "target", "expires_mono_ms"]);
      return {
        grant_id: asRemoteHex32(grantObj.grant_id, `${grantPath}.grant_id`),
        target: asRemoteTarget(grantObj.target, `${grantPath}.target`),
        expires_mono_ms: asRemoteInteger(
          grantObj.expires_mono_ms,
          `${grantPath}.expires_mono_ms`,
        ),
      };
    }),
  };
}

export function validateRemotePolicyTarget(
  value: unknown,
  path = "$",
): RemotePolicyTarget {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["target", "allowed_values"]);
  return {
    target: asRemoteTarget(obj.target, `${path}.target`),
    allowed_values: asRemoteAllowedValues(
      obj.allowed_values,
      `${path}.allowed_values`,
    ),
  };
}

export function validateRemotePolicyRequest(
  value: unknown,
  path = "$",
): RemotePolicyRequest {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["enabled", "targets"]);
  const targets = asArray(obj.targets, `${path}.targets`);
  if (targets.length > MAX_REMOTE_TARGETS) {
    fail("too many remote targets", `${path}.targets`);
  }
  return {
    enabled: asBoolean(obj.enabled, `${path}.enabled`),
    targets: targets.map((target, index) =>
      validateRemotePolicyTarget(target, `${path}.targets[${index}]`),
    ),
  };
}

export function validateRemoteOkResponse(
  value: unknown,
  path = "$",
): RemoteOkResponse {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["ok"]);
  if (obj.ok !== true) {
    fail("remote ok response must be true", `${path}.ok`);
  }
  return { ok: true };
}

export function validateRemoteEnrollStartRequest(
  value: unknown,
  path = "$",
): RemoteEnrollStartRequest {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["credential_id", "origin", "rp_id"]);
  return {
    credential_id: asRemoteCredentialId(obj.credential_id, `${path}.credential_id`),
    origin: asRemoteOrigin(obj.origin, `${path}.origin`),
    rp_id: asRemoteRpId(obj.rp_id, `${path}.rp_id`),
  };
}

export function validateRemoteEnrollChallenge(
  value: unknown,
  path = "$",
): RemoteEnrollChallenge {
  const obj = asObject(value, path);
  checkKeys(obj, path, [
    "challenge_id",
    "challenge_b64",
    "origin",
    "rp_id",
    "expires_utc_ms",
  ]);
  return {
    challenge_id: asRemoteHex32(obj.challenge_id, `${path}.challenge_id`),
    challenge_b64: validateRemoteChallengeBase64(obj.challenge_b64, `${path}.challenge_b64`),
    origin: asRemoteOrigin(obj.origin, `${path}.origin`),
    rp_id: asRemoteRpId(obj.rp_id, `${path}.rp_id`),
    expires_utc_ms: asRemoteTimestamp(
      obj.expires_utc_ms,
      `${path}.expires_utc_ms`,
    ),
  };
}

export function validateRemoteWebAuthnAssertion(
  value: unknown,
  path = "$",
): RemoteWebAuthnAssertion {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["id", "rawId", "type", "response"]);
  if (obj.type !== "public-key") {
    fail("WebAuthn assertion type must be public-key", `${path}.type`);
  }
  return {
    id: asRemoteCredentialId(obj.id, `${path}.id`),
    rawId: asRemoteCredentialId(obj.rawId, `${path}.rawId`),
    type: "public-key",
    response: asRemoteWebAuthnAssertionResponse(
      obj.response,
      `${path}.response`,
    ),
  };
}

export function validateRemoteEnrollFinishRequest(
  value: unknown,
  path = "$",
): RemoteEnrollFinishRequest {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["challenge_id", "credential_id", "response"]);
  return {
    challenge_id: asRemoteHex32(obj.challenge_id, `${path}.challenge_id`),
    credential_id: asRemoteCredentialId(obj.credential_id, `${path}.credential_id`),
    response: validateRemoteWebAuthnAssertion(obj.response, `${path}.response`),
  };
}

export function validateRemoteGrantResponse(
  value: unknown,
  path = "$",
): RemoteGrantResponse {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["grant_id", "expires_mono_ms"]);
  return {
    grant_id: asRemoteHex32(obj.grant_id, `${path}.grant_id`),
    expires_mono_ms: asRemoteInteger(
      obj.expires_mono_ms,
      `${path}.expires_mono_ms`,
    ),
  };
}

export function validateRemoteRevokeRequest(
  value: unknown,
  path = "$",
): RemoteRevokeRequest {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["grant_id"]);
  return { grant_id: asRemoteHex32(obj.grant_id, `${path}.grant_id`) };
}

export function validateRemoteKillSwitchRequest(
  value: unknown,
  path = "$",
): RemoteKillSwitchRequest {
  const obj = asObject(value, path);
  checkKeys(obj, path, ["engage"]);
  return { engage: asBoolean(obj.engage, `${path}.engage`) };
}
