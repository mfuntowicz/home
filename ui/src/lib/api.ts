import type {
  ApiErrorBody,
  AuthStatus,
  CommandRequest,
  CommandResponse,
  DiscoveryResponse,
  DiscoveryScanResponse,
  HistoryQuery,
  HistoryResponse,
  IgnoreResponse,
  InstancePatchRequest,
  InstanceResponse,
  InstancesResponse,
  LocatorConfirmRequest,
  LocatorConfirmResponse,
  RemoteEnrollChallenge,
  RemoteEnrollFinishRequest,
  RemoteEnrollStartRequest,
  RemoteGrantResponse,
  RemoteKillSwitchRequest,
  RemoteOkResponse,
  RemotePolicyRequest,
  RemoteRevokeRequest,
  RemoteStatusResponse,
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

/** Typed error for protocol v1 REST failures. */
export class ApiError extends Error {
  readonly status: number;
  readonly body: ApiErrorBody;

  constructor(status: number, body: ApiErrorBody) {
    super(body.message);
    this.name = "ApiError";
    this.status = status;
    this.body = body;
  }

  get code(): string {
    return this.body.code;
  }

  get requestId(): string {
    return this.body.request_id;
  }

  get retryable(): boolean {
    return this.body.retryable;
  }
}

/** Error raised when the network request itself did not complete. */
export class TransportError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "TransportError";
  }
}

export interface EventHandlers {
  onEvent(event: SseEvent, eventId: string): void;
  onOpen?(): void;
  onError?(error: unknown): void;
  onClose?(): void;
}

export interface EventSubscription {
  close(): void;
}

export interface OpenEventsOptions {
  lastEventId?: string | null;
}

/**
 * All browser network access goes through this interface. Components never
 * call fetch or EventSource directly.
 */
export interface HomeClient {
  getAuthSession(): Promise<AuthStatus>;
  enroll(code: string): Promise<void>;
  login(): Promise<void>;
  recover(code: string): Promise<void>;
  logout(): Promise<void>;
  revokeSessions(): Promise<number>;
  getSession(): Promise<SessionResponse>;
  getSnapshot(): Promise<SnapshotResponse>;
  postCommand(request: CommandRequest): Promise<CommandResponse>;
  getCommand(id: string): Promise<CommandResponse>;
  getHistory(query: HistoryQuery): Promise<HistoryResponse>;
  getDiscovery(signal?: AbortSignal): Promise<DiscoveryResponse>;
  startDiscoveryScan(signal?: AbortSignal): Promise<DiscoveryScanResponse>;
  confirmLocator(request: LocatorConfirmRequest): Promise<LocatorConfirmResponse>;
  startSetup(request: SetupRequest): Promise<SetupResponse>;
  stepSetup(setupId: string, request: SetupStepRequest): Promise<SetupResponse>;
  cancelSetup(setupId: string): Promise<SetupCancelResponse>;
  ignoreCandidate(id: string, ignored: boolean): Promise<IgnoreResponse>;
  getInstances(): Promise<InstancesResponse>;
  patchInstance(
    id: string,
    patch: InstancePatchRequest,
  ): Promise<InstanceResponse>;
  getRules(): Promise<RulesResponse>;
  putRule(id: string, request: RulePutRequest): Promise<RulePutResponse>;
  deleteRule(id: string, request: RuleDeleteRequest): Promise<RuleDeleteResponse>;
  getRemoteStatus(): Promise<RemoteStatusResponse>;
  putRemotePolicy(request: RemotePolicyRequest): Promise<RemoteOkResponse>;
  startRemoteEnrollment(
    request: RemoteEnrollStartRequest,
  ): Promise<RemoteEnrollChallenge>;
  finishRemoteEnrollment(
    request: RemoteEnrollFinishRequest,
  ): Promise<RemoteGrantResponse>;
  revokeRemoteGrant(request: RemoteRevokeRequest): Promise<RemoteOkResponse>;
  setRemoteKillSwitch(
    request: RemoteKillSwitchRequest,
  ): Promise<RemoteOkResponse>;
  openEvents(
    handlers: EventHandlers,
    options?: OpenEventsOptions,
  ): EventSubscription;
}
