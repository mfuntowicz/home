import { describe, expect, test } from "bun:test";
import { ApiError } from "../src/lib/api";
import { createLiveClient, type FetchLike } from "../src/lib/client";
import { protocolFixtures } from "../src/lib/fixtures";
import { ProtocolError } from "../src/lib/json";
import { buildSetupFields, confirmPendingLocator, setCandidateIgnored } from "../src/lib/discovery";
import type { EventHandlers } from "../src/lib/api";
import type { SseEvent } from "../src/lib/types";
import { flushMicrotasks, readProtocolText } from "./helpers";

interface RecordedRequest {
  url: string;
  init: RequestInit | undefined;
}

function makeFetch(
  handler: (url: string, init: RequestInit | undefined) => Response | Promise<Response>,
): { fetch: FetchLike; requests: RecordedRequest[] } {
  const requests: RecordedRequest[] = [];
  const fetch: FetchLike = async (input, init) => {
    let url: string;
    if (typeof input === "string") {
      url = input;
    } else if (input instanceof URL) {
      url = input.toString();
    } else {
      url = input.url;
    }
    requests.push({ url, init });
    return await handler(url, init);
  };
  return { fetch, requests };
}

function jsonResponse(body: string, status = 200): Response {
  return new Response(body, {
    status,
    headers: { "content-type": "application/json" },
  });
}

function sseResponse(
  chunks: string[],
  status = 200,
): Response {
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(encoder.encode(chunk));
      }
      controller.close();
    },
  });
  return new Response(stream, {
    status,
    headers: { "content-type": "text/event-stream" },
  });
}

function splitChunks(text: string, size: number): string[] {
  const chunks: string[] = [];
  for (let index = 0; index < text.length; index += size) {
    chunks.push(text.slice(index, index + size));
  }
  return chunks;
}

describe("live HTTP client", () => {
  test("GETs same-origin JSON endpoints and validates responses", async () => {
    const rawSnapshot = await readProtocolText("api/valid/snapshot-response.json");
    const { fetch, requests } = makeFetch((url) => {
      if (url === "/v1/snapshot") {
        return jsonResponse(rawSnapshot);
      }
      throw new Error(`unexpected path ${url}`);
    });
    const client = createLiveClient({ fetch });
    const snapshot = await client.getSnapshot();
    expect(snapshot).toEqual(protocolFixtures.snapshot);
    expect(requests).toHaveLength(1);
    expect(requests[0]!.url).toBe("/v1/snapshot");
    expect(requests[0]!.init?.method).toBe("GET");
    expect(requests[0]!.init?.credentials).toBe("same-origin");
    expect(requests[0]!.init?.cache).toBe("no-store");
    const headers = new Headers(requests[0]!.init?.headers);
    expect(headers.get("Accept")).toBe("application/json");
  });

  test("supports a configured base path without changing the API contract", async () => {
    const rawSession = await readProtocolText("api/valid/session-response.json");
    const { fetch, requests } = makeFetch((url) => {
      expect(url).toBe("/home/v1/session");
      return jsonResponse(rawSession);
    });
    const client = createLiveClient({ fetch, baseUrl: "/home/" });
    expect(await client.getSession()).toEqual(protocolFixtures.session);
    expect(requests).toHaveLength(1);
  });

  test("POSTs validated commands and encodes identifiers and queries", async () => {
    const rawCommands = await readProtocolText("api/valid/commands-response.json");
    const rawHistory = await readProtocolText("api/valid/history-response.json");
    const { fetch, requests } = makeFetch((url) => {
      if (url === "/v1/commands") {
        return jsonResponse(rawCommands, 202);
      }
      if (url.startsWith("/v1/history?")) {
        return jsonResponse(rawHistory);
      }
      return jsonResponse(
        JSON.stringify({ command_id: "id/with space", status: "accepted" }),
      );
    });
    const client = createLiveClient({ fetch, csrfToken: "token" });
    const response = await client.postCommand(protocolFixtures.commandRequest);
    expect(response).toEqual(protocolFixtures.commandResponse);
    const postRequest = requests[0]!;
    expect(postRequest.url).toBe("/v1/commands");
    expect(postRequest.init?.method).toBe("POST");
    const postHeaders = new Headers(postRequest.init?.headers);
    expect(postHeaders.get("Content-Type")).toBe("application/json");
    expect(JSON.parse(String(postRequest.init?.body))).toEqual(
      protocolFixtures.commandRequest,
    );

    const history = await client.getHistory(protocolFixtures.historyQuery);
    expect(history).toEqual(protocolFixtures.history);
    const historyRequest = requests[1]!;
    const [historyPath, queryText] = historyRequest.url.split("?");
    expect(historyPath).toBe("/v1/history");
    const params = new URLSearchParams(queryText);
    expect(params.get("capability")).toBe(
      protocolFixtures.historyQuery.capability,
    );
    expect(params.get("start_utc_ms")).toBe(
      String(protocolFixtures.historyQuery.start_utc_ms),
    );
    expect(params.get("end_utc_ms")).toBe(
      String(protocolFixtures.historyQuery.end_utc_ms),
    );
    expect(params.get("resolution")).toBe(
      protocolFixtures.historyQuery.resolution,
    );
    expect(params.get("cursor")).toBe(
      protocolFixtures.historyQuery.cursor ?? null,
    );

    const byId = await client.getCommand("id/with space");
    expect(byId.command_id).toBe("id/with space");
    expect(requests[2]!.url).toBe("/v1/commands/id%2Fwith%20space");
  });

  test("starts manual setup and posts wire values, omitting unused optional fields", async () => {
    const local = { value: "local_lan", label: "Local LAN (legacy adapter)" };
    const cloud = { value: "onecta_cloud", label: "ONECTA cloud" };
    const { fetch, requests } = makeFetch((url) => {
      if (url === "/v1/setup") {
        return jsonResponse(JSON.stringify({
          setup_id: "daikin",
          step: {
            step_token: "configure",
            type: "typed_form",
            fields: [
              { name: "protocol", kind: "enum", required: true, options: [local, cloud] },
              { name: "host", kind: "host", required: false },
              { name: "onecta_token", kind: "secret", required: false },
              { name: "enabled", kind: "boolean", required: true },
            ],
          },
        }));
      }
      return jsonResponse(JSON.stringify({
        setup_id: "daikin",
        step: { type: "completion", step_token: "done", instance_id: "unit" },
      }));
    });
    const client = createLiveClient({ fetch, csrfToken: "token" });
    const { setup_id, step } = await client.startSetup({ integration: "daikin", candidate_id: "manual" });
    expect(JSON.parse(String(requests[0]!.init?.body))).toEqual({
      integration: "daikin", candidate_id: "manual",
    });
    if (step.type !== "typed_form") throw new Error("expected a setup form");
    const option = step.fields[0]!.options![0]!;
    expect(option.label).toBe(local.label);
    expect(() => buildSetupFields(step.fields, { protocol: option.label })).toThrow(/option/);
    expect(() => buildSetupFields(step.fields, { protocol: "" })).toThrow(/required/);
    const input = buildSetupFields(step.fields, {
      protocol: option.value, host: "192.0.2.1", onecta_token: "", enabled: true,
    });
    await client.stepSetup(setup_id, { step_token: step.step_token, input });
    expect(requests[1]!.url).toBe("/v1/setup/daikin/steps");
    expect(JSON.parse(String(requests[1]!.init?.body))).toEqual({
      step_token: "configure",
      input: { type: "fields", values: { protocol: "local_lan", host: "192.0.2.1", enabled: true } },
    });
    expect(buildSetupFields(step.fields, {
      protocol: cloud.value, host: "", onecta_token: "test-token", enabled: false,
    }).values).toEqual({ protocol: "onecta_cloud", onecta_token: "test-token", enabled: false });
  });

  test("restores a server-ignored candidate and reloads the discovery lists", async () => {
    const candidate = protocolFixtures.discovery.ignored[0]!;
    let ignored = true;
    const { fetch, requests } = makeFetch((url) => {
      if (url === "/v1/discovery") {
        return jsonResponse(JSON.stringify(ignored
          ? { candidates: [], ignored: [candidate] }
          : { candidates: [candidate], ignored: [] }));
      }
      ignored = false;
      return jsonResponse(JSON.stringify({ candidate_id: candidate.id, ignored: false }));
    });
    const client = createLiveClient({ fetch, csrfToken: "token" });
    const discovery = await client.getDiscovery();
    const restored = await setCandidateIgnored(client, discovery.ignored[0]!.id, false);
    expect(requests[1]!.url).toBe(`/v1/discovery/${candidate.id}/ignore`);
    expect(requests[1]!.init?.method).toBe("POST");
    expect(JSON.parse(String(requests[1]!.init?.body))).toEqual({ ignored: false });
    expect(restored).toEqual({ candidates: [candidate], ignored: [] });
  });

  test("confirms exactly the pending locator reviewed by the owner with CSRF", async () => {
    const { fetch, requests } = makeFetch((url) => {
      if (url === "/v1/discovery/locators/confirm") {
        return Response.json(protocolFixtures.locatorConfirmResponse);
      }
      return Response.json({ ...protocolFixtures.discovery, pending_locators: [] });
    });
    const client = createLiveClient({ fetch, csrfToken: "owner-token" });
    const results = await confirmPendingLocator(client, protocolFixtures.discovery.pending_locators![0]!);
    expect(requests.map((request) => request.url)).toEqual([
      "/v1/discovery/locators/confirm", "/v1/discovery",
    ]);
    expect(requests[0]!.init?.method).toBe("POST");
    expect(new Headers(requests[0]!.init?.headers).get("x-csrf-token")).toBe("owner-token");
    expect(JSON.parse(String(requests[0]!.init?.body))).toEqual(protocolFixtures.locatorConfirmRequest);
    expect(results.pending_locators).toEqual([]);
    expect(results.ignored).toEqual(protocolFixtures.discovery.ignored);
  });

  test("maps HTTP failures to sanitized ApiError bodies", async () => {
    const rawError = await readProtocolText("api/valid/error-409.json");
    const { fetch } = makeFetch(() => jsonResponse(rawError, 409));
    const client = createLiveClient({ fetch, csrfToken: "token" });
    try {
      await client.patchInstance("hue-bridge-1", { enabled: false });
      throw new Error("expected ApiError");
    } catch (error) {
      expect(error).toBeInstanceOf(ApiError);
      if (error instanceof ApiError) {
        expect(error.status).toBe(409);
        expect(error.code).toBe("conflict");
        expect(error.requestId).toBe("req-error-409");
        expect(error.retryable).toBe(false);
        expect(error.body).toEqual(protocolFixtures.errors[409]!);
      }
    }
  });

  test("rejects duplicate keys, fractional values, and unknown fields strictly", async () => {
    const duplicate = makeFetch(() =>
      jsonResponse('{"features":["local_ui"],"features":[]}'),
    );
    await expect(
      createLiveClient({ fetch: duplicate.fetch }).getSession(),
    ).rejects.toBeInstanceOf(ProtocolError);

    const rawSnapshot = await readProtocolText("api/valid/snapshot-response.json");
    const fractional = rawSnapshot.replace('"value": 60', '"value": 60.5');
    const fractionalFetch = makeFetch(() => jsonResponse(fractional));
    await expect(
      createLiveClient({ fetch: fractionalFetch.fetch }).getSnapshot(),
    ).rejects.toThrow(/fractional/);

    const unknownField = rawSnapshot.replace(
      '"revision": "34",',
      '"revision": "34", "extra": true,',
    );
    const unknownFetch = makeFetch(() => jsonResponse(unknownField));
    await expect(
      createLiveClient({ fetch: unknownFetch.fetch }).getSnapshot(),
    ).rejects.toThrow(/unknown field/);
  });

  test("validates request bodies before touching the network", async () => {
    const { fetch, requests } = makeFetch(() => {
      throw new Error("network should not be called");
    });
    const client = createLiveClient({ fetch });
    expect(() =>
      client.postCommand({
        ...protocolFixtures.commandRequest,
        expected_revision: "034",
      }),
    ).toThrow(/canonical decimal/);
    expect(requests).toHaveLength(0);
  });

  test("sends captured Space CSRF token on state-changing requests and SSE", async () => {
    const rawSession = await readProtocolText("api/valid/session-response.json");
    const rawCommands = await readProtocolText("api/valid/commands-response.json");
    const rawRemoteOk = JSON.stringify({ ok: true });
    const delta = protocolFixtures.events[0]!;
    const { fetch, requests } = makeFetch((url, init) => {
      if (url === "/v1/session") {
        return new Response(rawSession, {
          status: 200,
          headers: {
            "content-type": "application/json",
            "x-csrf-token": "space-csrf-token",
          },
        });
      }
      if (url === "/v1/commands") {
        expect(new Headers(init?.headers).get("x-csrf-token")).toBe(
          "space-csrf-token",
        );
        return jsonResponse(rawCommands, 202);
      }
      if (url === "/v1/remote/kill-switch") {
        expect(new Headers(init?.headers).get("x-csrf-token")).toBe(
          "space-csrf-token",
        );
        expect(init?.method).toBe("POST");
        return jsonResponse(rawRemoteOk);
      }
      if (url === "/v1/events") {
        expect(new Headers(init?.headers).get("x-csrf-token")).toBe(
          "space-csrf-token",
        );
        return sseResponse([`id: ${delta.event_id}\ndata: ${JSON.stringify(delta)}\n\n`]);
      }
      throw new Error(`unexpected path ${url}`);
    });
    const client = createLiveClient({ fetch });
    await client.getSession();
    await client.postCommand(protocolFixtures.commandRequest);
    expect(await client.setRemoteKillSwitch({ engage: true })).toEqual({ ok: true });
    const done = Promise.withResolvers<void>();
    client.openEvents({
      onEvent() {},
      onClose() {
        done.resolve();
      },
    });
    await done.promise;
    expect(requests.map((request) => request.url)).toEqual([
      "/v1/session",
      "/v1/commands",
      "/v1/remote/kill-switch",
      "/v1/events",
    ]);
  });

  test("bootstraps local CSRF token from auth session before a mutation", async () => {
    const rawSession = await readProtocolText("api/valid/session-response.json");
    const { fetch, requests } = makeFetch((url, init) => {
      if (url === "/v1/session") {
        return jsonResponse(rawSession);
      }
      if (url === "/v1/auth/session") {
        return jsonResponse(
          JSON.stringify({
            authenticated: true,
            enrolled: true,
            principal: "local-owner",
            csrf_token: "local-csrf-token",
          }),
        );
      }
      if (url === "/v1/remote/revoke") {
        expect(new Headers(init?.headers).get("x-csrf-token")).toBe(
          "local-csrf-token",
        );
        return jsonResponse(JSON.stringify({ ok: true }));
      }
      throw new Error(`unexpected path ${url}`);
    });
    const client = createLiveClient({ fetch });
    await client.getSession();
    await client.revokeRemoteGrant({ grant_id: "0123456789abcdef0123456789abcdef" });
    expect(requests.map((request) => request.url)).toEqual([
      "/v1/session",
      "/v1/auth/session",
      "/v1/remote/revoke",
    ]);
  });
});

describe("live SSE client", () => {
  test("parses chunked SSE events and resumes using Last-Event-ID", async () => {
    const delta = protocolFixtures.events[0]!;
    const availability = protocolFixtures.events[2]!;
    const marker = protocolFixtures.events[3]!;
    const payload =
      `id: ${delta.event_id}\r\nevent: delta\r\ndata: ${JSON.stringify(delta)}\r\n\r\n` +
      `id: ${availability.event_id}\ndata: ${JSON.stringify(availability)}\n\n` +
      `id: ${marker.event_id}\nevent: resync\ndata: ${JSON.stringify(marker)}\n\n`;
    const { fetch, requests } = makeFetch(() =>
      sseResponse(splitChunks(payload, 9)),
    );
    const client = createLiveClient({ fetch });
    const events: Array<{ event: SseEvent; eventId: string }> = [];
    let opened = 0;
    let closed = 0;
    let errorSeen: unknown = null;
    const done = Promise.withResolvers<void>();
    const handlers: EventHandlers = {
      onOpen() {
        opened += 1;
      },
      onEvent(event, eventId) {
        events.push({ event, eventId });
      },
      onError(error) {
        errorSeen = error;
      },
      onClose() {
        closed += 1;
        done.resolve();
      },
    };
    client.openEvents(handlers, { lastEventId: "evt-34" });
    await done.promise;
    expect(errorSeen).toBeNull();
    expect(opened).toBe(1);
    expect(closed).toBe(1);
    expect(events).toEqual([
      { event: delta, eventId: "evt-35" },
      { event: availability, eventId: "evt-37" },
      { event: marker, eventId: "evt-38" },
    ]);
    expect(requests).toHaveLength(1);
    expect(requests[0]!.url).toBe("/v1/events");
    const headers = new Headers(requests[0]!.init?.headers);
    expect(headers.get("Accept")).toBe("text/event-stream");
    expect(headers.get("Last-Event-ID")).toBe("evt-34");
  });

  test("omits Last-Event-ID on a fresh subscription", async () => {
    const delta = protocolFixtures.events[0]!;
    const payload = `id: ${delta.event_id}\ndata: ${JSON.stringify(delta)}\n\n`;
    const { fetch, requests } = makeFetch(() => sseResponse([payload]));
    const done = Promise.withResolvers<void>();
    createLiveClient({ fetch }).openEvents({
      onEvent() {},
      onClose() {
        done.resolve();
      },
    });
    await done.promise;
    const headers = new Headers(requests[0]!.init?.headers);
    expect(headers.get("Last-Event-ID")).toBeNull();
  });

  test("rejects SSE id mismatches and malformed payloads", async () => {
    const delta = protocolFixtures.events[0]!;
    const mismatchPayload = `id: evt-other\ndata: ${JSON.stringify(delta)}\n\n`;
    const mismatch = makeFetch(() => sseResponse([mismatchPayload]));
    const mismatchError = Promise.withResolvers<unknown>();
    const mismatchEvents: SseEvent[] = [];
    createLiveClient({ fetch: mismatch.fetch }).openEvents({
      onEvent(event) {
        mismatchEvents.push(event);
      },
      onError(error) {
        mismatchError.resolve(error);
      },
    });
    expect(await mismatchError.promise).toBeInstanceOf(ProtocolError);
    expect(mismatchEvents).toEqual([]);

    const malformed = makeFetch(() => sseResponse(["data: not-json\n\n"]));
    const malformedError = Promise.withResolvers<unknown>();
    createLiveClient({ fetch: malformed.fetch }).openEvents({
      onEvent() {},
      onError(error) {
        malformedError.resolve(error);
      },
    });
    expect(await malformedError.promise).toBeInstanceOf(ProtocolError);
  });

  test("surfaces non-2xx stream failures as ApiError", async () => {
    const rawError = await readProtocolText("api/valid/error-401.json");
    const { fetch } = makeFetch(() => jsonResponse(rawError, 401));
    const errorResult = Promise.withResolvers<unknown>();
    createLiveClient({ fetch }).openEvents({
      onEvent() {},
      onError(error) {
        errorResult.resolve(error);
      },
    });
    const error = await errorResult.promise;
    expect(error).toBeInstanceOf(ApiError);
    if (error instanceof ApiError) {
      expect(error.status).toBe(401);
      expect(error.code).toBe("unauthenticated");
    }
  });

  test("rejects unsafe Last-Event-ID header values without a request", async () => {
    const { fetch, requests } = makeFetch(() => {
      throw new Error("should not fetch");
    });
    const errorResult = Promise.withResolvers<unknown>();
    createLiveClient({ fetch }).openEvents(
      {
        onEvent() {},
        onError(error) {
          errorResult.resolve(error);
        },
      },
      { lastEventId: "bad\r\nInjected: value" },
    );
    await flushMicrotasks();
    expect(requests).toHaveLength(0);
    expect(await errorResult.promise).toBeInstanceOf(ProtocolError);
  });

  test("close aborts the stream and suppresses callbacks", async () => {
    const encoder = new TextEncoder();
    const delta = protocolFixtures.events[0]!;
    let cancelled = false;
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(
          encoder.encode(
            `id: ${delta.event_id}\ndata: ${JSON.stringify(delta)}\n\n`,
          ),
        );
      },
      cancel() {
        cancelled = true;
      },
    });
    const response = new Response(stream, {
      status: 200,
      headers: { "content-type": "text/event-stream" },
    });
    const { fetch } = makeFetch(() => response);
    const eventSeen = Promise.withResolvers<void>();
    const closed = Promise.withResolvers<void>();
    const subscription = createLiveClient({ fetch }).openEvents({
      onEvent() {
        eventSeen.resolve();
      },
      onClose() {
        closed.resolve();
      },
    });
    await eventSeen.promise;
    subscription.close();
    await flushMicrotasks();
    expect(cancelled).toBe(true);
    let closedSeen = false;
    void closed.promise.then(() => {
      closedSeen = true;
    });
    await flushMicrotasks();
    expect(closedSeen).toBe(false);
  });
});
