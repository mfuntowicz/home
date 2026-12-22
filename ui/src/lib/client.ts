import {
  ApiError,
  TransportError,
  type EventHandlers,
  type EventSubscription,
  type HomeClient,
  type OpenEventsOptions,
} from "./api";
import { parseStrictJson, ProtocolError } from "./json";
import { SseParser } from "./sse";
import { assertPasskey, browserPasskeys, createPasskey, type PasskeyStore } from "./webauthn";
import type {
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
import {
  isSafeCsrfToken,
  validateApiErrorBody,
  validateAuthSession,
  validateAuthStatus,
  validateCommandRequest,
  validateCommandResponse,
  validateDiscoveryResponse,
  validateDiscoveryScanRequest,
  validateDiscoveryScanResponse,
  validateHistoryQuery,
  validateHistoryResponse,
  validateIgnoreRequest,
  validateIgnoreResponse,
  validateInstancePatchRequest,
  validateInstanceResponse,
  validateInstancesResponse,
  validateLocatorConfirmRequest,
  validateLocatorConfirmResponse,
  validateLoginStart,
  validateLogout,
  validateRegistrationStart,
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
  validateSessionRevocation,
  validateSessionResponse,
  validateSetupCancelResponse,
  validateSetupRequest,
  validateSetupResponse,
  validateSetupStepRequest,
  validateSnapshotResponse,
  validateSseEvent,
} from "./validate";

export { ApiError, TransportError } from "./api";
export type {
  EventHandlers,
  EventSubscription,
  HomeClient,
  OpenEventsOptions,
} from "./api";

export type FetchLike = (
  input: RequestInfo | URL,
  init?: RequestInit,
) => Promise<Response>;

export interface LiveClientOptions {
  fetch?: FetchLike;
  baseUrl?: string;
  maxResponseBytes?: number;
  csrfToken?: string;
  credentials?: PasskeyStore;
  onUnauthorized?: () => void;
}

const DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024;
const CSRF_HEADER_NAME = "x-csrf-token";
const AUTH_SESSION_PATH = "/v1/auth/session";
const STATE_CHANGING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

function normalizeBaseUrl(baseUrl: string): string {
  if (baseUrl.length === 0) {
    return "";
  }
  return baseUrl.endsWith("/") ? baseUrl.slice(0, -1) : baseUrl;
}

async function readUtf8Body(
  response: Response,
  maxBytes: number,
): Promise<string> {
  const declared = response.headers.get("content-length");
  if (declared !== null) {
    const length = Number(declared);
    if (Number.isFinite(length) && length > maxBytes) {
      throw new ProtocolError("response body exceeds size limit");
    }
  }
  const buffer = await response.arrayBuffer();
  if (buffer.byteLength > maxBytes) {
    throw new ProtocolError("response body exceeds size limit");
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(buffer);
  } catch {
    throw new ProtocolError("response body is not valid UTF-8");
  }
}

function parseJsonBody(text: string): unknown {
  return parseStrictJson(text);
}

function isSafeHeaderEventId(lastEventId: string): boolean {
  return (
    lastEventId.length > 0 &&
    lastEventId.length <= 1024 &&
    !/[\r\n\0]/.test(lastEventId)
  );
}

export function createLiveClient(options: LiveClientOptions = {}): HomeClient {
  const fetchFn: FetchLike = options.fetch ?? ((input, init) => fetch(input, init));
  const baseUrl = normalizeBaseUrl(options.baseUrl ?? "");
  const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;

  let csrfToken: string | null =
    options.csrfToken !== undefined && isSafeCsrfToken(options.csrfToken)
      ? options.csrfToken
      : null;
  let statusRequest: Promise<AuthStatus> | null = null;

  function getAuthSession(): Promise<AuthStatus> {
    // Concurrent first mutations share the status read, never the mutation.
    statusRequest ??= getJson(AUTH_SESSION_PATH, validateAuthStatus)
      .then((status) => {
        csrfToken = status.authenticated ? status.csrf_token : null;
        return status;
      })
      .finally(() => { statusRequest = null; });
    return statusRequest;
  }

  function unauthorized(): void {
    csrfToken = null;
    options.onUnauthorized?.();
  }

  async function request<T>(
    method: string,
    path: string,
    body: unknown,
    validate: (value: unknown) => T,
    { ceremony = false, signal }: { ceremony?: boolean; signal?: AbortSignal } = {},
  ): Promise<T> {
    const normalizedMethod = method.toUpperCase();
    const stateChanging = !ceremony && STATE_CHANGING_METHODS.has(normalizedMethod);
    if (stateChanging && csrfToken === null) {
      const status = await getAuthSession();
      if (!status.authenticated) {
        unauthorized();
        throw new ProtocolError("Sign in before making changes.");
      }
    }
    const headers: Record<string, string> = { Accept: "application/json" };
    if (stateChanging && csrfToken !== null) {
      headers[CSRF_HEADER_NAME] = csrfToken;
    }
    const init: RequestInit = {
      method: normalizedMethod,
      credentials: "same-origin",
      mode: "same-origin",
      redirect: "error",
      signal,
      cache: "no-store",
      headers,
    };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }
    let response: Response;
    try {
      response = await fetchFn(`${baseUrl}${path}`, init);
    } catch (cause) {
      throw new TransportError("network request failed", { cause });
    }
    if (response.status === 401 && !ceremony && path !== "/v1/session" &&
        path !== AUTH_SESSION_PATH && path !== "/v1/remote/enroll/finish") {
      // The remote verifier also uses 401 for a rejected assertion, not a
      // rejected owner session. Let the owner see that error in place.
      unauthorized();
    }
    let text: string;
    try {
      text = await readUtf8Body(response, maxResponseBytes);
    } catch (cause) {
      throw new TransportError("failed to read response body", { cause });
    }
    if (!response.ok) {
      const parsed = parseJsonBody(text);
      const errorBody = validateApiErrorBody(parsed);
      throw new ApiError(response.status, errorBody);
    }
    const result = validate(response.status === 204 ? undefined : parseJsonBody(text));
    if (path === "/v1/session") {
      const header = response.headers.get(CSRF_HEADER_NAME);
      if (header !== null && isSafeCsrfToken(header)) csrfToken = header;
    }
    return result;
  }

  function getJson<T>(
    path: string,
    validate: (value: unknown) => T,
  ): Promise<T> {
    return request("GET", path, undefined, validate);
  }

  function sendJson<T>(
    method: string,
    path: string,
    body: unknown,
    validate: (value: unknown) => T,
  ): Promise<T> {
    return request(method, path, body, validate);
  }

  async function register(route: "enroll" | "recovery", code: string): Promise<void> {
    // Check support before consuming the single-use console code.
    const store = browserPasskeys(options.credentials);
    if (code.length === 0 || code.length > 256) throw new ProtocolError("Enter the console code.");
    const { ceremony_id, publicKey } = await request(
      "POST", `/v1/auth/${route}/start`, { code }, validateRegistrationStart, { ceremony: true },
    );
    const credential = await createPasskey(store, publicKey);
    const session = await request(
      "POST", `/v1/auth/${route}/finish`, { ceremony_id, credential }, validateAuthSession, { ceremony: true },
    );
    csrfToken = session.csrf_token;
  }

  function openEvents(
    handlers: EventHandlers,
    openOptions: OpenEventsOptions = {},
  ): EventSubscription {
    const abortController = new AbortController();
    let closedByClient = false;
    let finished = false;
    let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;

    const finish = (error?: unknown) => {
      if (closedByClient || finished) {
        return;
      }
      finished = true;
      if (error !== undefined) {
        handlers.onError?.(error);
      }
      handlers.onClose?.();
    };

    const lastEventId = openOptions.lastEventId ?? null;
    if (lastEventId !== null && !isSafeHeaderEventId(lastEventId)) {
      queueMicrotask(() => {
        finish(new ProtocolError("invalid Last-Event-ID value"));
      });
      return {
        close() {
          closedByClient = true;
        },
      };
    }

    const dispatch = (message: {
      id: string | null;
      event: string | null;
      data: string;
    }) => {
      const parsed = parseJsonBody(message.data);
      const event = validateSseEvent(parsed);
      if (message.id !== null && message.id !== event.event_id) {
        throw new ProtocolError("SSE id does not match event_id");
      }
      if (/[\r\n\0]/.test(event.event_id)) {
        throw new ProtocolError("event_id contains control characters");
      }
      if (
        message.event !== null &&
        message.event !== "message" &&
        message.event !== event.type
      ) {
        throw new ProtocolError("unexpected SSE event field");
      }
      handlers.onEvent(event, event.event_id);
    };

    const run = async () => {
      try {
        const headers: Record<string, string> = {
          Accept: "text/event-stream",
        };
        if (lastEventId !== null) {
          headers["Last-Event-ID"] = lastEventId;
        }
        if (csrfToken !== null) {
          headers[CSRF_HEADER_NAME] = csrfToken;
        }
        let response: Response;
        try {
          response = await fetchFn(`${baseUrl}/v1/events`, {
            method: "GET",
            headers,
            credentials: "same-origin",
            mode: "same-origin",
            redirect: "error",
            cache: "no-store",
            signal: abortController.signal,
          });
        } catch (cause) {
          if (!closedByClient) {
            finish(new TransportError("event stream connection failed", { cause }));
          }
          return;
        }
        if (closedByClient) {
          return;
        }
        if (response.status === 401) unauthorized();
        if (!response.ok) {
          const text = await readUtf8Body(response, maxResponseBytes);
          const parsed = parseJsonBody(text);
          finish(new ApiError(response.status, validateApiErrorBody(parsed)));
          return;
        }
        const contentType = response.headers.get("content-type") ?? "";
        if (!contentType.toLowerCase().startsWith("text/event-stream")) {
          finish(new ProtocolError("event stream response is not text/event-stream"));
          return;
        }
        if (!response.body) {
          finish(new ProtocolError("event stream response has no body"));
          return;
        }
        handlers.onOpen?.();
        reader = response.body.getReader();
        const decoder = new TextDecoder("utf-8", { fatal: true });
        const parser = new SseParser();
        for (;;) {
          const { value, done } = await reader.read();
          if (closedByClient) {
            return;
          }
          if (done) {
            break;
          }
          if (value && value.length > 0) {
            const text = decoder.decode(value, { stream: true });
            for (const message of parser.feed(text)) {
              dispatch(message);
            }
          }
        }
        const tail = decoder.decode();
        if (tail.length > 0) {
          for (const message of parser.feed(tail)) {
            dispatch(message);
          }
        }
        for (const message of parser.end()) {
          dispatch(message);
        }
        finish();
      } catch (error) {
        if (!closedByClient) {
          if (error instanceof ApiError || error instanceof ProtocolError) {
            finish(error);
          } else {
            finish(new TransportError("event stream failed", { cause: error }));
          }
        }
      }
    };

    void run();

    return {
      close() {
        closedByClient = true;
        abortController.abort();
        if (reader) {
          void reader.cancel().catch(() => undefined);
        }
      },
    };
  }

  return {
    getAuthSession,
    enroll(code) {
      return register("enroll", code);
    },
    recover(code) {
      return register("recovery", code);
    },
    async login() {
      const store = browserPasskeys(options.credentials);
      const { login_id, publicKey } = await request(
        "POST", "/v1/auth/login/start", {}, validateLoginStart, { ceremony: true },
      );
      const credential = await assertPasskey(store, publicKey);
      const session = await request(
        "POST", "/v1/auth/login/finish", { login_id, credential }, validateAuthSession, { ceremony: true },
      );
      csrfToken = session.csrf_token;
    },
    async logout() {
      await sendJson("POST", "/v1/auth/logout", {}, validateLogout);
      csrfToken = null;
    },
    async revokeSessions() {
      const revoked = await sendJson("POST", "/v1/auth/revoke-sessions", {}, validateSessionRevocation);
      csrfToken = null;
      return revoked;
    },
    getSession(): Promise<SessionResponse> {
      return getJson("/v1/session", validateSessionResponse);
    },
    getSnapshot(): Promise<SnapshotResponse> {
      return getJson("/v1/snapshot", validateSnapshotResponse);
    },
    postCommand(requestBody: CommandRequest): Promise<CommandResponse> {
      const validated = validateCommandRequest(requestBody);
      return sendJson(
        "POST",
        "/v1/commands",
        validated,
        validateCommandResponse,
      );
    },
    getCommand(id: string): Promise<CommandResponse> {
      return getJson(
        `/v1/commands/${encodeURIComponent(id)}`,
        validateCommandResponse,
      );
    },
    getHistory(query: HistoryQuery): Promise<HistoryResponse> {
      const validated = validateHistoryQuery(query);
      const params = new URLSearchParams();
      params.set("capability", validated.capability);
      params.set("start_utc_ms", String(validated.start_utc_ms));
      params.set("end_utc_ms", String(validated.end_utc_ms));
      params.set("resolution", validated.resolution);
      if (validated.cursor !== undefined) {
        params.set("cursor", validated.cursor);
      }
      return getJson(`/v1/history?${params.toString()}`, validateHistoryResponse);
    },
    getDiscovery(signal?: AbortSignal): Promise<DiscoveryResponse> {
      return request("GET", "/v1/discovery", undefined, validateDiscoveryResponse, { signal });
    },
    startDiscoveryScan(signal?: AbortSignal): Promise<DiscoveryScanResponse> {
      return request(
        "POST",
        "/v1/discovery/scans",
        validateDiscoveryScanRequest({}),
        validateDiscoveryScanResponse,
        { signal },
      );
    },
    confirmLocator(input: LocatorConfirmRequest): Promise<LocatorConfirmResponse> {
      return sendJson(
        "POST",
        "/v1/discovery/locators/confirm",
        validateLocatorConfirmRequest(input),
        validateLocatorConfirmResponse,
      );
    },
    startSetup(requestBody: SetupRequest): Promise<SetupResponse> {
      const body = validateSetupRequest(requestBody);
      return sendJson("POST", "/v1/setup", body, validateSetupResponse);
    },
    stepSetup(
      setupId: string,
      requestBody: SetupStepRequest,
    ): Promise<SetupResponse> {
      const body = validateSetupStepRequest(requestBody);
      return sendJson(
        "POST",
        `/v1/setup/${encodeURIComponent(setupId)}/steps`,
        body,
        validateSetupResponse,
      );
    },
    cancelSetup(setupId: string): Promise<SetupCancelResponse> {
      return sendJson(
        "DELETE",
        `/v1/setup/${encodeURIComponent(setupId)}`,
        undefined,
        validateSetupCancelResponse,
      );
    },
    ignoreCandidate(id: string, ignored: boolean): Promise<IgnoreResponse> {
      const body = validateIgnoreRequest({ ignored });
      return sendJson(
        "POST",
        `/v1/discovery/${encodeURIComponent(id)}/ignore`,
        body,
        validateIgnoreResponse,
      );
    },
    getInstances(): Promise<InstancesResponse> {
      return getJson("/v1/instances", validateInstancesResponse);
    },
    patchInstance(
      id: string,
      patch: InstancePatchRequest,
    ): Promise<InstanceResponse> {
      const body = validateInstancePatchRequest(patch);
      return sendJson(
        "PATCH",
        `/v1/instances/${encodeURIComponent(id)}`,
        body,
        validateInstanceResponse,
      );
    },
    getRules(): Promise<RulesResponse> {
      return getJson("/v1/rules", validateRulesResponse);
    },
    putRule(id: string, requestBody: RulePutRequest): Promise<RulePutResponse> {
      const body = validateRulePutRequest(requestBody);
      return sendJson(
        "PUT",
        `/v1/rules/${encodeURIComponent(id)}`,
        body,
        validateRulePutResponse,
      );
    },
    deleteRule(
      id: string,
      requestBody: RuleDeleteRequest,
    ): Promise<RuleDeleteResponse> {
      const body = validateRuleDeleteRequest(requestBody);
      return sendJson(
        "DELETE",
        `/v1/rules/${encodeURIComponent(id)}`,
        body,
        validateRuleDeleteResponse,
      );
    },
    getRemoteStatus(): Promise<RemoteStatusResponse> {
      return getJson("/v1/remote", validateRemoteStatusResponse);
    },
    putRemotePolicy(requestBody: RemotePolicyRequest): Promise<RemoteOkResponse> {
      const body = validateRemotePolicyRequest(requestBody);
      return sendJson(
        "PUT",
        "/v1/remote/policy",
        body,
        validateRemoteOkResponse,
      );
    },
    startRemoteEnrollment(
      requestBody: RemoteEnrollStartRequest,
    ): Promise<RemoteEnrollChallenge> {
      const body = validateRemoteEnrollStartRequest(requestBody);
      return sendJson(
        "POST",
        "/v1/remote/enroll/start",
        body,
        validateRemoteEnrollChallenge,
      );
    },
    finishRemoteEnrollment(
      requestBody: RemoteEnrollFinishRequest,
    ): Promise<RemoteGrantResponse> {
      const body = validateRemoteEnrollFinishRequest(requestBody);
      return sendJson(
        "POST",
        "/v1/remote/enroll/finish",
        body,
        validateRemoteGrantResponse,
      );
    },
    revokeRemoteGrant(requestBody: RemoteRevokeRequest): Promise<RemoteOkResponse> {
      const body = validateRemoteRevokeRequest(requestBody);
      return sendJson(
        "POST",
        "/v1/remote/revoke",
        body,
        validateRemoteOkResponse,
      );
    },
    setRemoteKillSwitch(
      requestBody: RemoteKillSwitchRequest,
    ): Promise<RemoteOkResponse> {
      const body = validateRemoteKillSwitchRequest(requestBody);
      return sendJson(
        "POST",
        "/v1/remote/kill-switch",
        body,
        validateRemoteOkResponse,
      );
    },
    openEvents,
  };
}

/**
 * Selects the live same-origin client unless the build explicitly requests the
 * protocol fixture client via VITE_HOME_CLIENT=fixture.
 * A static import would eagerly validate and bundle simulation data even
 * when the fixture-only module is excluded from the production deployment.
 */
const fixtureClient = import.meta.env.VITE_HOME_CLIENT === "fixture"
  ? (await import("./fixtureClient")).createFixtureClient
  : null;

export function createDefaultClient(options: LiveClientOptions = {}): HomeClient {
  return fixtureClient ? fixtureClient() : createLiveClient(options);
}
