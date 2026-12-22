import {
  ApiError,
  type EventHandlers,
  type EventSubscription,
  type HomeClient,
  type OpenEventsOptions,
} from "./api";
import { protocolFixtures } from "./fixtures";
import type {
  ApiValue,
  AuthStatus,
  CommandRequest,
  CommandResponse,
  DiscoveryResponse,
  DiscoveryScanResponse,
  HistoryQuery,
  HistoryResponse,
  IgnoreResponse,
  Instance,
  InstancePatchRequest,
  InstanceResponse,
  InstancesResponse,
  RemoteEnrollChallenge,
  RemoteEnrollFinishRequest,
  RemoteEnrollStartRequest,
  RemoteGrantResponse,
  RemoteGrantStatus,
  RemoteKillSwitchRequest,
  RemoteOkResponse,
  RemotePolicyRequest,
  RemoteRevokeRequest,
  RemoteStatusResponse,
  RemoteTargetStatus,
  Rule,
  RuleDeleteRequest,
  RuleDeleteResponse,
  RulePutRequest,
  RulePutResponse,
  RulesResponse,
  SessionResponse,
  SetupCancelResponse,
  SetupRequest,
  SetupResponse,
  SetupStepRequest,
  SnapshotResponse,
  SseEvent,
} from "./types";
import {
  validateCommandRequest,
  validateCommandResponse,
  validateHistoryQuery,
  validateHistoryResponse,
  validateIgnoreRequest,
  validateIgnoreResponse,
  validateInstancePatchRequest,
  validateInstanceResponse,
  validateInstancesResponse,
  validateLocatorConfirmRequest,
  validateRemoteEnrollChallenge,
  validateRemoteEnrollFinishRequest,
  validateRemoteEnrollStartRequest,
  validateRemoteGrantResponse,
  validateRemoteKillSwitchRequest,
  validateRemoteOkResponse,
  validateRemotePolicyRequest,
  validateRemoteRevokeRequest,
  validateRemoteStatusResponse,
  validateRuleDeleteRequest,
  validateRuleDeleteResponse,
  validateRulePutRequest,
  validateRulePutResponse,
  validateRulesResponse,
  validateSetupCancelResponse,
  validateSetupRequest,
  validateSetupResponse,
  validateSetupStepRequest,
} from "./validate";

export interface FixtureClientOptions {
  emitEvents?: boolean;
  eventDelayMs?: number;
  owner?: "new" | "signed-out" | "signed-in";
}

interface FixtureChallenge {
  challenge_id: string;
  challenge_b64: string;
  origin: string;
  rp_id: string;
  credential_id: string;
  expires_utc_ms: number;
  expires_mono_ms: number;
}

function initialRemoteStatus(): RemoteStatusResponse {
  return {
    enabled: false,
    kill_switch: false,
    policy_version: 1,
    connector_connected: true,
    targets: [],
    grants: [],
  };
}


function remoteTargetKindForFixtureValues(
  allowedValues: readonly ApiValue[],
): RemoteTargetStatus["kind"] {
  const first = allowedValues[0];
  if (typeof first === "boolean") {
    return "power";
  }
  if (typeof first === "string") {
    return "climate_mode";
  }
  if (Array.isArray(first)) {
    return "rgb";
  }
  if (typeof first === "number") {
    return "brightness";
  }
  throw new Error("unsupported fixture remote target values");
}
function fixtureTimestamp(baseMs: number, offsetMs: number): number {
  return baseMs + offsetMs;
}

function fixtureError(status: number): ApiError {
  const body = protocolFixtures.errors[status];
  if (!body) {
    throw new Error(`no fixture error for status ${status}`);
  }
  return new ApiError(status, structuredClone(body));
}

export function createFixtureClient(
  options: FixtureClientOptions = {},
): HomeClient {
  const emitEvents = options.emitEvents ?? true;
  const eventDelayMs = options.eventDelayMs ?? 0;
  let enrolled = options.owner !== "new";
  let authenticated = (options.owner ?? "signed-in") === "signed-in";

  let rules: Rule[] = protocolFixtures.rules.rules.map((rule) =>
    structuredClone(rule),
  );
  const ruleRevisions = new Map(Object.entries(protocolFixtures.rules.revisions));
  const discovery = structuredClone(protocolFixtures.discovery);

  let instances: Instance[] = protocolFixtures.instances.instances.map(
    (instance) => structuredClone(instance),
  );

  const commandStatuses = new Map<string, CommandResponse["status"]>();
  const commandFingerprints = new Map<string, string>();

  let remote = initialRemoteStatus();
  let remotePolicyVersion = 1;
  let pendingChallenge: FixtureChallenge | null = null;
  let remoteGrantSequence = 1;
  const remoteGrantExpiryMonoMs = 900_000;

  return {
    async getAuthSession(): Promise<AuthStatus> {
      return authenticated
        ? { authenticated: true, enrolled, principal: "local-owner", csrf_token: "fixture-session" }
        : { authenticated: false, enrolled };
    },
    async enroll(code) {
      if (enrolled) throw fixtureError(409);
      if (!code) throw fixtureError(401);
      enrolled = authenticated = true;
    },
    async recover(code) {
      if (!enrolled) throw fixtureError(409);
      if (!code) throw fixtureError(401);
      authenticated = true;
    },
    async login() {
      if (!enrolled) throw fixtureError(409);
      authenticated = true;
    },
    async logout() {
      authenticated = false;
    },
    async revokeSessions() {
      if (!authenticated) throw fixtureError(401);
      authenticated = false;
      return 1;
    },
    async getSession(): Promise<SessionResponse> {
      if (!authenticated) throw fixtureError(401);
      return structuredClone(protocolFixtures.session);
    },
    async getSnapshot(): Promise<SnapshotResponse> {
      return structuredClone(protocolFixtures.snapshot);
    },
    async postCommand(requestBody: CommandRequest): Promise<CommandResponse> {
      const request = validateCommandRequest(requestBody);
      const fingerprint = JSON.stringify(request);
      const existing = commandFingerprints.get(request.command_id);
      if (existing !== undefined) {
        if (existing !== fingerprint) {
          throw fixtureError(409);
        }
        const status = commandStatuses.get(request.command_id) ?? "accepted";
        return validateCommandResponse({
          command_id: request.command_id,
          status,
        });
      }
      if (
        request.expected_epoch !== protocolFixtures.snapshot.epoch ||
        request.expected_revision !== protocolFixtures.snapshot.revision
      ) {
        throw fixtureError(409);
      }
      commandFingerprints.set(request.command_id, fingerprint);
      commandStatuses.set(
        request.command_id,
        protocolFixtures.commandResponse.status,
      );
      return validateCommandResponse({
        command_id: request.command_id,
        status: protocolFixtures.commandResponse.status,
      });
    },
    async getCommand(id: string): Promise<CommandResponse> {
      const status = commandStatuses.get(id);
      if (status === undefined) {
        throw fixtureError(403);
      }
      return validateCommandResponse({ command_id: id, status });
    },
    async getHistory(query: HistoryQuery): Promise<HistoryResponse> {
      const validated = validateHistoryQuery(query);
      return validateHistoryResponse({
        capability: validated.capability,
        resolution: validated.resolution,
        cursor: null,
        rows: structuredClone(protocolFixtures.history.rows),
      });
    },
    async getDiscovery(): Promise<DiscoveryResponse> {
      return structuredClone(discovery);
    },
    async startDiscoveryScan(): Promise<DiscoveryScanResponse> {
      return structuredClone(protocolFixtures.discoveryScanResponse);
    },
    async confirmLocator(input) {
      const request = validateLocatorConfirmRequest(input);
      const pending = discovery.pending_locators ?? [];
      const index = pending.findIndex((locator) =>
        locator.key === request.key && locator.interface === request.interface &&
        locator.address === request.address && locator.port === request.port,
      );
      if (index < 0) throw fixtureError(409);
      pending.splice(index, 1);
      return structuredClone(protocolFixtures.locatorConfirmResponse);
    },
    async startSetup(requestBody: SetupRequest): Promise<SetupResponse> {
      const request = validateSetupRequest(requestBody);
      return structuredClone(request.candidate_id === "manual"
        ? protocolFixtures.setupTypedFormResponse : protocolFixtures.setupResponse);
    },
    async stepSetup(
      setupId: string,
      requestBody: SetupStepRequest,
    ): Promise<SetupResponse> {
      validateSetupStepRequest(requestBody);
      if (requestBody.input.type === "retry") {
        return validateSetupResponse({
          setup_id: setupId,
          step: structuredClone(protocolFixtures.setupResponse.step),
        });
      }
      return validateSetupResponse({
        setup_id: setupId,
        step: {
          type: "completion",
          step_token: "step-complete",
          instance_id: "hue-bridge-1",
        },
      });
    },
    async cancelSetup(setupId: string): Promise<SetupCancelResponse> {
      return validateSetupCancelResponse({
        setup_id: setupId,
        cancelled: protocolFixtures.setupCancelResponse.cancelled,
      });
    },
    async ignoreCandidate(id: string, ignored: boolean): Promise<IgnoreResponse> {
      const request = validateIgnoreRequest({ ignored });
      const from = request.ignored ? discovery.candidates : discovery.ignored;
      const to = request.ignored ? discovery.ignored : discovery.candidates;
      const index = from.findIndex((candidate) => candidate.id === id);
      if (index >= 0) {
        to.push(from.splice(index, 1)[0]!);
      } else if (!to.some((candidate) => candidate.id === id)) {
        throw fixtureError(400);
      }
      return validateIgnoreResponse({
        candidate_id: id,
        ignored: request.ignored,
      });
    },
    async getInstances(): Promise<InstancesResponse> {
      return validateInstancesResponse({
        instances: instances.map((instance) => structuredClone(instance)),
      });
    },
    async patchInstance(
      id: string,
      patch: InstancePatchRequest,
    ): Promise<InstanceResponse> {
      const validated = validateInstancePatchRequest(patch);
      const index = instances.findIndex((instance) => instance.id === id);
      if (index === -1) {
        throw fixtureError(400);
      }
      const current = instances[index] as Instance;
      const updated: Instance = structuredClone(current);
      if (validated.area_id !== undefined) {
        if (validated.area_id === null) {
          delete updated.area_id;
        } else {
          updated.area_id = validated.area_id;
        }
      }
      if (validated.enabled !== undefined) {
        updated.enabled = validated.enabled;
      }
      if (validated.request_reauthentication === true) {
        updated.status = "reauth_required";
      }
      instances = instances.map((instance, instanceIndex) =>
        instanceIndex === index ? updated : instance,
      );
      return validateInstanceResponse({ instance: updated });
    },
    async getRules(): Promise<RulesResponse> {
      return validateRulesResponse({
        rules,
        revisions: Object.fromEntries(ruleRevisions),
      });
    },
    async putRule(
      id: string,
      requestBody: RulePutRequest,
    ): Promise<RulePutResponse> {
      const request = validateRulePutRequest(requestBody);
      if (request.rule.id !== id) {
        throw fixtureError(400);
      }
      const currentRevision = ruleRevisions.get(id) ?? "0";
      if (request.expected_revision !== currentRevision) {
        throw fixtureError(409);
      }
      const nextRevision = (BigInt(request.expected_revision) + 1n).toString();
      const stored = structuredClone(request.rule);
      const index = rules.findIndex((rule) => rule.id === id);
      if (index === -1) {
        rules = [...rules, stored];
      } else {
        rules = rules.map((rule, ruleIndex) =>
          ruleIndex === index ? stored : rule,
        );
      }
      ruleRevisions.set(id, nextRevision);
      return validateRulePutResponse({ rule: stored, revision: nextRevision });
    },
    async deleteRule(
      id: string,
      requestBody: RuleDeleteRequest,
    ): Promise<RuleDeleteResponse> {
      const request = validateRuleDeleteRequest(requestBody);
      const currentRevision = ruleRevisions.get(id);
      if (
        currentRevision === undefined ||
        request.expected_revision !== currentRevision
      ) {
        throw fixtureError(409);
      }
      rules = rules.filter((rule) => rule.id !== id);
      ruleRevisions.delete(id);
      return validateRuleDeleteResponse({
        id,
        deleted: protocolFixtures.ruleDeleteResponse.deleted,
      });
    },
    async getRemoteStatus(): Promise<RemoteStatusResponse> {
      return validateRemoteStatusResponse(structuredClone(remote));
    },
    async putRemotePolicy(
      requestBody: RemotePolicyRequest,
    ): Promise<RemoteOkResponse> {
      const request = validateRemotePolicyRequest(requestBody);
      if (remote.kill_switch && request.enabled) {
        throw fixtureError(403);
      }
      remote.targets = request.targets.map((target) => ({
        target: target.target,
        kind: remoteTargetKindForFixtureValues(target.allowed_values),
        allowed_values: structuredClone(target.allowed_values),
      }));
      remote.enabled = request.enabled && !remote.kill_switch;
      remote.policy_version = ++remotePolicyVersion;
      remote.grants = [];
      pendingChallenge = null;
      return validateRemoteOkResponse({ ok: true });
    },
    async startRemoteEnrollment(
      requestBody: RemoteEnrollStartRequest,
    ): Promise<RemoteEnrollChallenge> {
      const request = validateRemoteEnrollStartRequest(requestBody);
      if (!remote.enabled || remote.kill_switch || remote.targets.length === 0) {
        throw fixtureError(403);
      }
      const now = 1_766_352_000_000;
      pendingChallenge = {
        challenge_id: `challenge-${remote.policy_version}`,
        challenge_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        origin: request.origin,
        rp_id: request.rp_id,
        credential_id: request.credential_id,
        expires_utc_ms: fixtureTimestamp(now, 60_000),
        expires_mono_ms: 60_000,
      };
      return validateRemoteEnrollChallenge({
        challenge_id: pendingChallenge.challenge_id,
        challenge_b64: pendingChallenge.challenge_b64,
        origin: pendingChallenge.origin,
        rp_id: pendingChallenge.rp_id,
        expires_utc_ms: pendingChallenge.expires_utc_ms,
      });
    },
    async finishRemoteEnrollment(
      requestBody: RemoteEnrollFinishRequest,
    ): Promise<RemoteGrantResponse> {
      const request = validateRemoteEnrollFinishRequest(requestBody);
      const challenge = pendingChallenge;
      if (challenge === null) {
        throw fixtureError(400);
      }
      if (
        challenge.challenge_id !== request.challenge_id ||
        challenge.credential_id !== request.credential_id ||
        challenge.expires_mono_ms <= 0
      ) {
        pendingChallenge = null;
        throw fixtureError(400);
      }
      const grantId = `${"0".repeat(30)}${remoteGrantSequence}`;
      remote.grants = remote.targets.map(
        (target): RemoteGrantStatus => ({
          grant_id: grantId,
          target: target.target,
          expires_mono_ms: remoteGrantExpiryMonoMs,
        }),
      );
      remoteGrantSequence += 1;
      pendingChallenge = null;
      return validateRemoteGrantResponse({
        grant_id: grantId,
        expires_mono_ms: remoteGrantExpiryMonoMs,
      });
    },
    async revokeRemoteGrant(
      requestBody: RemoteRevokeRequest,
    ): Promise<RemoteOkResponse> {
      const request = validateRemoteRevokeRequest(requestBody);
      remote.grants = remote.grants.filter(
        (grant) => grant.grant_id !== request.grant_id,
      );
      return validateRemoteOkResponse({ ok: true });
    },
    async setRemoteKillSwitch(
      requestBody: RemoteKillSwitchRequest,
    ): Promise<RemoteOkResponse> {
      const request = validateRemoteKillSwitchRequest(requestBody);
      if (request.engage) {
        remote.enabled = false;
        remote.kill_switch = true;
        remote.connector_connected = false;
        remote.grants = [];
        remote.targets = [];
        pendingChallenge = null;
      } else {
        remote.kill_switch = false;
        remote.connector_connected = true;
      }
      return validateRemoteOkResponse({ ok: true });
    },
    openEvents(
      handlers: EventHandlers,
      openOptions: OpenEventsOptions = {},
    ): EventSubscription {
      let closed = false;
      let eventIndex = 0;
      const lastEventId = openOptions.lastEventId ?? null;
      if (lastEventId !== null) {
        const found = protocolFixtures.events.findIndex(
          (event) => event.event_id === lastEventId,
        );
        eventIndex = found === -1 ? 0 : found + 1;
      }
      const cancels = new Set<() => void>();
      const scheduleNext = () => {
        if (
          closed ||
          !emitEvents ||
          eventIndex >= protocolFixtures.events.length
        ) {
          return;
        }
        const event = protocolFixtures.events[eventIndex] as SseEvent;
        eventIndex += 1;
        let cancel = () => {};
        const handle = setTimeout(() => {
          cancels.delete(cancel);
          if (closed) {
            return;
          }
          handlers.onEvent(structuredClone(event), event.event_id);
          scheduleNext();
        }, eventDelayMs);
        cancel = () => clearTimeout(handle);
        cancels.add(cancel);
      };
      queueMicrotask(() => {
        if (closed) {
          return;
        }
        handlers.onOpen?.();
        scheduleNext();
      });
      return {
        close() {
          closed = true;
          for (const cancel of cancels) {
            cancel();
          }
          cancels.clear();
        },
      };
    },
  };
}
