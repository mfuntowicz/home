/** Shared protocol v1 types for the browser API. */

export type ApiValue =
  | boolean
  | number
  | string
  | [number, number, number]
  | null;

export type Quality =
  | "unknown"
  | "restored"
  | "confirmed"
  | "estimated"
  | "assumed"
  | "stale"
  | "unavailable";

export type Access = "read" | "read_write" | "action";

export type CommandStatus =
  | "accepted"
  | "submitted"
  | "confirmed"
  | "assumed"
  | "unknown"
  | "failed"
  | "rejected"
  | "expired"
  | "conflict";

export const COMMAND_STATUSES: readonly CommandStatus[] = [
  "accepted",
  "submitted",
  "confirmed",
  "assumed",
  "unknown",
  "failed",
  "rejected",
  "expired",
  "conflict",
];

export type DescriptorKind =
  | "power"
  | "brightness"
  | "color_temperature"
  | "rgb"
  | "motion"
  | "illuminance"
  | "contact"
  | "temperature"
  | "humidity"
  | "battery"
  | "button"
  | "climate_mode"
  | "target_temperature"
  | "fan_mode"
  | "cover_position"
  | "cover_action"
  | "energy"
  | "power_draw"
  | "power_flow"
  | "energy_returned"
  | "machine_state"
  | "remaining_time"
  | "machine_action"
  | "wrinkle_prevention"
  | "sanitize"
  | "machine_remote_control"
  | "device_status"
  | "wan_status"
  | "client_count"
  | "port_state"
  | "link_speed"
  | "recording_state"
  | "event";

export interface Area {
  id: string;
  name: string;
  parent_id?: string;
}

export interface Device {
  id: string;
  instance_id: string;
  name: string;
  area_id?: string;
  available: boolean;
}

export interface Descriptor {
  target: string;
  device_id: string;
  kind: DescriptorKind;
  unit: string;
  access: Access;
  min?: number;
  max?: number;
  step?: number;
  precision?: number;
  enum_values?: string[];
}

export interface Observation {
  target: string;
  device_id: string;
  value: ApiValue;
  quality: Quality;
  observed_utc_ms: number;
  revision: string;
  desired?: ApiValue;
  pending_command_id?: string;
}

export interface AuthSession {
  authenticated: true;
  principal: string;
  csrf_token: string;
}

export type AuthStatus =
  | { authenticated: false; enrolled: boolean }
  | (AuthSession & { enrolled: boolean });

export interface SessionResponse {
  features: string[];
}

export interface SnapshotResponse {
  epoch: string;
  revision: string;
  areas: Area[];
  devices: Device[];
  descriptors: Descriptor[];
  observations: Observation[];
}

export interface CommandRequest {
  v: 1;
  command_id: string;
  target: string;
  value: ApiValue;
  expected_epoch: string;
  expected_revision: string;
}

export interface CommandResponse {
  command_id: string;
  status: CommandStatus;
}

export interface HistoryQuery {
  capability: string;
  start_utc_ms: number;
  end_utc_ms: number;
  resolution: string;
  cursor?: string;
}

export interface HistoryRow {
  value: ApiValue;
  quality: Quality;
  ts_utc_ms: number;
}

export interface HistoryResponse {
  capability: string;
  resolution: string;
  cursor: string | null;
  rows: HistoryRow[];
}

export type DiscoveryTransport = "mdns" | "ssdp" | "ble" | "vendor" | "manual";

export interface Candidate {
  id: string;
  integration: string;
  integrations?: string[];
  driver_selection_required?: true;
  transport: DiscoveryTransport;
  interface?: string;
  service_type: string;
  instance_name: string;
  addresses: string[];
  port?: number;
  attributes?: Record<string, string>;
  expires_mono_ms: number;
}

export interface LocatorConfirmRequest {
  key: string;
  interface: string;
  address: string;
  port: number;
}

export interface LocatorConfirmResponse {
  confirmed: true;
}

export interface PendingLocator extends LocatorConfirmRequest {
  integration: string;
  identity: string;
  instance_id: string;
  service_type: string;
  expires_mono_ms: number;
}

export interface DiscoveryResponse {
  candidates: Candidate[];
  ignored: Candidate[];
  pending_locators?: PendingLocator[];
}

export interface DiscoveryScanResponse {
  scan_id: string;
}

export type SetupFormFieldKind =
  | "text"
  | "secret"
  | "pin"
  | "boolean"
  | "enum"
  | "host";

export interface SetupFormField {
  name: string;
  kind: SetupFormFieldKind;
  required?: boolean;
  label?: string;
  options?: Array<{ value: string; label: string }>;
}

export interface SetupSelectionOption {
  id: string;
  label: string;
}

export type SetupStep =
  | { type: "information"; step_token: string; text: string }
  | { type: "physical_button"; step_token: string; text: string }
  | {
      type: "typed_form";
      step_token: string;
      fields: SetupFormField[];
    }
  | {
      type: "selection";
      step_token: string;
      options: SetupSelectionOption[];
    }
  | { type: "completion"; step_token: string; instance_id: string }
  | {
      type: "recoverable_failure";
      step_token: string;
      message: string;
      retryable: boolean;
    };

export interface SetupResponse {
  setup_id: string;
  step: SetupStep;
}

export interface SetupCancelResponse {
  setup_id: string;
  cancelled: true;
}

export interface IgnoreResponse {
  candidate_id: string;
  ignored: boolean;
}

export type InstanceStatus = "connected" | "disconnected" | "reauth_required";

export interface Instance {
  id: string;
  integration: string;
  name?: string;
  area_id?: string;
  enabled: boolean;
  status: InstanceStatus;
}

export interface InstancesResponse {
  instances: Instance[];
}

export interface InstanceResponse {
  instance: Instance;
}

export interface RuleSchedule {
  time: string;
  days?: string[];
  timezone?: "Europe/Paris";
}

export interface RuleWindow {
  start: string;
  end: string;
  days?: string[];
  timezone?: "Europe/Paris";
}

export interface RuleTriggerBecomes {
  cap: string;
  becomes: ApiValue;
}

export interface RuleTriggerBecomesFor {
  cap: string;
  becomes: ApiValue;
  for_s: number;
}

export interface RuleTriggerEquals {
  cap: string;
  equals: ApiValue;
}

export interface RuleTriggerEqualsFor {
  cap: string;
  equals: ApiValue;
  for_s: number;
}

export interface RuleTriggerSchedule {
  schedule: RuleSchedule;
}

export type RuleTrigger =
  | RuleTriggerBecomes
  | RuleTriggerBecomesFor
  | RuleTriggerEquals
  | RuleTriggerEqualsFor
  | RuleTriggerSchedule;

export type RuleReleaseTrigger =
  | RuleTriggerBecomes
  | RuleTriggerBecomesFor
  | RuleTriggerEquals
  | RuleTriggerEqualsFor;

export type RuleCondition =
  | { window: RuleWindow }
  | { cap: string; equals: ApiValue }
  | { cap: string; lt: ApiValue }
  | { cap: string; lte: ApiValue }
  | { cap: string; gt: ApiValue }
  | { cap: string; gte: ApiValue };

export interface RuleSetAction {
  cap: string;
  set: ApiValue;
}

export interface RuleSceneAction {
  scene: string;
}

export interface RuleTimerBody {
  name: string;
  after_s: number;
  then: RuleNestAction[];
}

export interface RuleTimerAction {
  timer: RuleTimerBody;
}

export type RuleNestAction = RuleSetAction | RuleSceneAction;

export type RuleAction = RuleNestAction | RuleTimerAction;

export interface Rule {
  v: 1;
  id: string;
  when: RuleTrigger;
  if?: RuleCondition[];
  then: RuleAction[];
  release?: {
    when: RuleReleaseTrigger;
    then: RuleNestAction[];
  };
}

export interface RulesResponse {
  rules: Rule[];
  revisions: Record<string, string>;
}

export interface RulePutResponse {
  rule: Rule;
  revision: string;
}

export interface RuleDeleteResponse {
  id: string;
  deleted: true;
}

export interface DeltaObservationChange extends Observation {
  type: "observation";
}

export interface DeltaAvailabilityChange {
  type: "availability";
  device_id: string;
  available: boolean;
}

export type DeltaChange = DeltaObservationChange | DeltaAvailabilityChange;

export interface DeltaEvent {
  type: "delta";
  event_id: string;
  epoch: string;
  revision: string;
  changes: DeltaChange[];
}

export interface CommandResultEvent {
  type: "command_result";
  event_id: string;
  epoch: string;
  revision: string;
  command_id: string;
  status: CommandStatus;
}

export interface AvailabilityEvent {
  type: "availability";
  event_id: string;
  epoch: string;
  revision: string;
  device_id: string;
  available: boolean;
}

export interface ResyncEvent {
  type: "resync";
  event_id: string;
  epoch: string;
  revision: string;
}

export type SseEvent = DeltaEvent | CommandResultEvent | AvailabilityEvent | ResyncEvent;

export interface ApiErrorBody {
  code: string;
  request_id: string;
  message: string;
  retryable: boolean;
}

export interface SetupRequest {
  integration: string;
  candidate_id: string;
}

export type SetupInput =
  | { type: "confirmation"; confirmed: boolean }
  | { type: "fields"; values: Record<string, string | boolean> }
  | { type: "retry" }
  | { type: "cancel" };

export interface SetupStepRequest {
  step_token: string;
  input: SetupInput;
}

export interface IgnoreRequest {
  ignored: boolean;
}

export interface InstancePatchRequest {
  area_id?: string | null;
  enabled?: boolean;
  request_reauthentication?: boolean;
}

export interface RulePutRequest {
  expected_revision: string;
  rule: Rule;
}

export interface RuleDeleteRequest {
  expected_revision: string;
}

export type RemoteTargetKind =
  | "power"
  | "brightness"
  | "color_temperature"
  | "rgb"
  | "climate_mode"
  | "target_temperature";

export interface RemoteTargetStatus {
  target: string;
  kind: RemoteTargetKind;
  allowed_values: ApiValue[];
}

export interface RemoteGrantStatus {
  grant_id: string;
  target: string;
  expires_mono_ms: number;
}

export interface RemoteStatusResponse {
  enabled: boolean;
  kill_switch: boolean;
  policy_version: number;
  connector_connected: boolean;
  targets: RemoteTargetStatus[];
  grants: RemoteGrantStatus[];
}

export interface RemotePolicyTarget {
  target: string;
  allowed_values: ApiValue[];
}

export interface RemotePolicyRequest {
  enabled: boolean;
  targets: RemotePolicyTarget[];
}

export interface RemoteOkResponse {
  ok: true;
}

export interface RemoteEnrollStartRequest {
  credential_id: string;
  origin: string;
  rp_id: string;
}

export interface RemoteEnrollChallenge {
  challenge_id: string;
  challenge_b64: string;
  origin: string;
  rp_id: string;
  expires_utc_ms: number;
}

export interface RemoteWebAuthnAssertionResponse {
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
  userHandle?: string | null;
}

export interface RemoteWebAuthnAssertion {
  id: string;
  rawId: string;
  type: "public-key";
  response: RemoteWebAuthnAssertionResponse;
}

export interface RemoteEnrollFinishRequest {
  challenge_id: string;
  credential_id: string;
  response: RemoteWebAuthnAssertion;
}

export interface RemoteGrantResponse {
  grant_id: string;
  expires_mono_ms: number;
}

export interface RemoteRevokeRequest {
  grant_id: string;
}

export interface RemoteKillSwitchRequest {
  engage: boolean;
}

export const MAX_HISTORY_ROWS = 2000;
export const MAX_I64 = 9223372036854775807n;
