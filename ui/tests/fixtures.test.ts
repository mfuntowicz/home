import { describe, expect, test, vi } from "bun:test";
import { ApiError } from "../src/lib/api";
import { createFixtureClient } from "../src/lib/fixtureClient";
import { protocolFixtures } from "../src/lib/fixtures";
import { parseStrictJson } from "../src/lib/json";
import {
  validateApiErrorBody,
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
  validateRuleDeleteRequest,
  validateRule,
  validateRuleDeleteResponse,
  validateRulePutRequest,
  validateRulePutResponse,
  validateRulesResponse,
  validateSessionResponse,
  validateSetupCancelResponse,
  validateSetupRequest,
  validateSetupResponse,
  validateSetupStepRequest,
  validateSnapshotResponse,
  validateSseEvent,
} from "../src/lib/validate";
import {
  listProtocolJson,
  readProtocolStrictJson,
  readProtocolText,
} from "./helpers";

type Validator = (value: unknown) => unknown;

const API_FIXTURE_BINDINGS: Record<
  string,
  { get: () => unknown; validate: Validator }
> = {
  "command-request.json": {
    get: () => protocolFixtures.commandRequest,
    validate: validateCommandRequest,
  },
  "commands-response.json": {
    get: () => protocolFixtures.commandResponse,
    validate: validateCommandResponse,
  },
  "discovery-response.json": {
    get: () => protocolFixtures.discovery,
    validate: validateDiscoveryResponse,
  },
  "discovery-scan-request.json": {
    get: () => protocolFixtures.discoveryScanRequest,
    validate: validateDiscoveryScanRequest,
  },
  "discovery-scan-response.json": {
    get: () => protocolFixtures.discoveryScanResponse,
    validate: validateDiscoveryScanResponse,
  },
  "error-400.json": {
    get: () => protocolFixtures.errors[400],
    validate: validateApiErrorBody,
  },
  "error-401.json": {
    get: () => protocolFixtures.errors[401],
    validate: validateApiErrorBody,
  },
  "error-403.json": {
    get: () => protocolFixtures.errors[403],
    validate: validateApiErrorBody,
  },
  "error-409.json": {
    get: () => protocolFixtures.errors[409],
    validate: validateApiErrorBody,
  },
  "error-422.json": {
    get: () => protocolFixtures.errors[422],
    validate: validateApiErrorBody,
  },
  "error-429.json": {
    get: () => protocolFixtures.errors[429],
    validate: validateApiErrorBody,
  },
  "error-503.json": {
    get: () => protocolFixtures.errors[503],
    validate: validateApiErrorBody,
  },
  "events-availability.json": {
    get: () => protocolFixtures.events[2],
    validate: validateSseEvent,
  },
  "events-command-result.json": {
    get: () => protocolFixtures.events[1],
    validate: validateSseEvent,
  },
  "events-delta.json": {
    get: () => protocolFixtures.events[0],
    validate: validateSseEvent,
  },
  "events-resync.json": {
    get: () => protocolFixtures.events[3],
    validate: validateSseEvent,
  },
  "history-query.json": {
    get: () => protocolFixtures.historyQuery,
    validate: validateHistoryQuery,
  },
  "history-response.json": {
    get: () => protocolFixtures.history,
    validate: validateHistoryResponse,
  },
  "ignore-request.json": {
    get: () => protocolFixtures.ignoreRequest,
    validate: validateIgnoreRequest,
  },
  "ignore-response.json": {
    get: () => protocolFixtures.ignoreResponse,
    validate: validateIgnoreResponse,
  },
  "instance-patch-request.json": {
    get: () => protocolFixtures.instancePatchRequest,
    validate: validateInstancePatchRequest,
  },
  "instance-patch-response.json": {
    get: () => protocolFixtures.instancePatchResponse,
    validate: validateInstanceResponse,
  },
  "instances-response.json": {
    get: () => protocolFixtures.instances,
    validate: validateInstancesResponse,
  },
  "locator-confirm-request.json": {
    get: () => protocolFixtures.locatorConfirmRequest,
    validate: validateLocatorConfirmRequest,
  },
  "locator-confirm-response.json": {
    get: () => protocolFixtures.locatorConfirmResponse,
    validate: validateLocatorConfirmResponse,
  },
  "rule-delete-request.json": {
    get: () => protocolFixtures.ruleDeleteRequest,
    validate: validateRuleDeleteRequest,
  },
  "rule-delete-response.json": {
    get: () => protocolFixtures.ruleDeleteResponse,
    validate: validateRuleDeleteResponse,
  },
  "rule-put-request.json": {
    get: () => protocolFixtures.rulePutRequest,
    validate: validateRulePutRequest,
  },
  "rule-put-response.json": {
    get: () => protocolFixtures.rulePutResponse,
    validate: validateRulePutResponse,
  },
  "rules-response.json": {
    get: () => protocolFixtures.rules,
    validate: validateRulesResponse,
  },
  "session-response.json": {
    get: () => protocolFixtures.session,
    validate: validateSessionResponse,
  },
  "setup-cancel-response.json": {
    get: () => protocolFixtures.setupCancelResponse,
    validate: validateSetupCancelResponse,
  },
  "setup-request.json": {
    get: () => protocolFixtures.setupRequest,
    validate: validateSetupRequest,
  },
  "setup-response.json": {
    get: () => protocolFixtures.setupResponse,
    validate: validateSetupResponse,
  },
  "setup-step-request.json": {
    get: () => protocolFixtures.setupStepRequest,
    validate: validateSetupStepRequest,
  },
  "setup-typed-form-response.json": {
    get: () => protocolFixtures.setupTypedFormResponse,
    validate: validateSetupResponse,
  },
  "snapshot-response.json": {
    get: () => protocolFixtures.snapshot,
    validate: validateSnapshotResponse,
  },
};

describe("shared protocol/v1 fixture sync", () => {
  test("loads and validates every shared API valid fixture", async () => {
    const files = listProtocolJson("api/valid");
    expect(files).toEqual(Object.keys(API_FIXTURE_BINDINGS).sort());
    for (const file of files) {
      const binding = API_FIXTURE_BINDINGS[file];
      expect(binding, file).toBeDefined();
      if (!binding) {
        continue;
      }
      const raw = await readProtocolText(`api/valid/${file}`);
      const parsed = parseStrictJson(raw);
      expect(binding.validate(parsed), file).toEqual(parsed);
      expect(binding.get(), file).toEqual(parsed);
    }
  });

  test("resync is a control event with an epoch and a canonical revision, never inline state", () => {
    const marker = protocolFixtures.events[3];
    expect(() => validateSseEvent({ ...marker, changes: [] })).toThrow(/unknown field/);
    expect(() => validateSseEvent({ ...marker, epoch: "" })).toThrow(/epoch/);
    expect(() => validateSseEvent({ ...marker, revision: 1 })).toThrow(/revision/);
  });

  test("shares the rules valid fixture and request/error shapes", async () => {
    const parsedRule = validateRule(
      await readProtocolStrictJson("rules/valid/hall-evening.json"),
    );
    expect(protocolFixtures.rule).toEqual(parsedRule);
    expect(protocolFixtures.rules.rules[0]).toEqual(parsedRule);
  });
});

describe("fixture client", () => {
  test("serves every shared API fixture without drifting", async () => {
    const client = createFixtureClient({ emitEvents: false });
    expect(await client.getSession()).toEqual(protocolFixtures.session);
    expect(await client.getSnapshot()).toEqual(protocolFixtures.snapshot);
    expect(await client.getDiscovery()).toEqual(protocolFixtures.discovery);
    expect(await client.startDiscoveryScan()).toEqual(
      protocolFixtures.discoveryScanResponse,
    );
    expect(await client.getInstances()).toEqual(protocolFixtures.instances);
    expect(await client.getRules()).toEqual(protocolFixtures.rules);
    expect(await client.getHistory(protocolFixtures.historyQuery)).toEqual(
      protocolFixtures.history,
    );
    expect(await client.startSetup(protocolFixtures.setupRequest)).toEqual(
      protocolFixtures.setupResponse,
    );
    expect(await client.cancelSetup("setup-1")).toEqual(
      protocolFixtures.setupCancelResponse,
    );
    expect(
      await client.ignoreCandidate(
        protocolFixtures.ignoreResponse.candidate_id,
        protocolFixtures.ignoreRequest.ignored,
      ),
    ).toEqual(protocolFixtures.ignoreResponse);
    expect(
      await client.patchInstance(
        protocolFixtures.instancePatchResponse.instance.id,
        protocolFixtures.instancePatchRequest,
      ),
    ).toEqual(protocolFixtures.instancePatchResponse);
  });

  test("lists ignored candidates across refreshes and restores them by ID", async () => {
    const client = createFixtureClient({ emitEvents: false });
    const initial = await client.getDiscovery();
    const candidate = initial.candidates[0]!;
    await client.ignoreCandidate(candidate.id, true);
    const refreshed = await client.getDiscovery();
    expect(refreshed.candidates).not.toContainEqual(candidate);
    expect(refreshed.ignored).toContainEqual(candidate);
    await client.ignoreCandidate(candidate.id, false);
    expect(await client.getDiscovery()).toEqual(initial);
  });

  test("confirms only the reviewed tuple and consumes the pending relocation once", async () => {
    const client = createFixtureClient();
    const request = protocolFixtures.locatorConfirmRequest;
    await expect(client.confirmLocator({ ...request, port: 80 })).rejects.toMatchObject({ status: 409 });
    expect(await client.getDiscovery()).toEqual(protocolFixtures.discovery);
    expect(await client.confirmLocator(request)).toEqual(protocolFixtures.locatorConfirmResponse);
    expect(await client.getDiscovery()).toEqual({ ...protocolFixtures.discovery, pending_locators: [] });
    await expect(client.confirmLocator(request)).rejects.toMatchObject({ status: 409 });
  });

  test("a manual start offers the shared typed setup form, not the bridge button", async () => {
    const client = createFixtureClient();
    expect(await client.startSetup({ integration: "daikin", candidate_id: "manual" }))
      .toEqual(protocolFixtures.setupTypedFormResponse);
  });

  test("runs setup steps against fixture data", async () => {
    const client = createFixtureClient({ emitEvents: false });
    const step = await client.stepSetup(
      protocolFixtures.setupResponse.setup_id,
      protocolFixtures.setupStepRequest,
    );
    expect(step.step.type).toBe("completion");
  });

  test("uses each loaded revision for edits and deletes and rejects stale updates", async () => {
    const client = createFixtureClient({ emitEvents: false });
    const initial = await client.getRules();
    const rule = protocolFixtures.rulePutRequest.rule;
    const edit = { expected_revision: initial.revisions[rule.id]!, rule };
    const put = await client.putRule(rule.id, edit);
    expect(put.rule).toEqual(protocolFixtures.rulePutResponse.rule);
    expect(put.revision).toBe((BigInt(edit.expected_revision) + 1n).toString());
    await expect(client.putRule(rule.id, edit)).rejects.toMatchObject({ status: 409 });
    const reloaded = await client.getRules();
    expect(reloaded.revisions[rule.id]).toBe(put.revision);
    const deleted = await client.deleteRule(rule.id, {
      expected_revision: reloaded.revisions[rule.id]!,
    });
    expect(deleted).toEqual(protocolFixtures.ruleDeleteResponse);
    const afterDelete = await client.getRules();
    expect(afterDelete.revisions[rule.id]).toBeUndefined();
    expect(afterDelete.rules.find((item) => item.id === rule.id)).toBeUndefined();
  });

  test("deduplicates commands and reports conflicts for reused IDs", async () => {
    const client = createFixtureClient({ emitEvents: false });
    const request = protocolFixtures.commandRequest;
    const response = await client.postCommand(request);
    expect(response).toEqual(protocolFixtures.commandResponse);
    expect(await client.postCommand(request)).toEqual(response);
    expect(await client.getCommand(request.command_id)).toEqual(response);

    await expect(
      client.postCommand({ ...request, value: "off" }),
    ).rejects.toBeInstanceOf(ApiError);
    try {
      await client.postCommand({ ...request, value: "off" });
      throw new Error("expected conflict");
    } catch (error) {
      expect(error).toBeInstanceOf(ApiError);
      if (error instanceof ApiError) {
        expect(error.status).toBe(409);
        expect(error.code).toBe("conflict");
        expect(error.body).toEqual(protocolFixtures.errors[409]!);
      }
    }
    await expect(client.getCommand("missing-command")).rejects.toBeInstanceOf(
      ApiError,
    );
  });

  test("returns isolated snapshot clones", async () => {
    const client = createFixtureClient({ emitEvents: false });
    const first = await client.getSnapshot();
    first.devices[0]!.name = "mutated";
    const second = await client.getSnapshot();
    expect(second).toEqual(protocolFixtures.snapshot);
  });

  test("streams shared event fixtures and resumes after Last-Event-ID", async () => {
    vi.useFakeTimers();
    try {
      const client = createFixtureClient({ emitEvents: true, eventDelayMs: 1 });
      const received: string[] = [];
      const done = Promise.withResolvers<void>();
      const subscription = client.openEvents(
        {
          onEvent(event, eventId) {
            expect(event.event_id).toBe(eventId);
            received.push(eventId);
            if (event.type === "resync") {
              subscription.close();
              done.resolve();
            }
          },
          onError(error) {
            done.reject(error instanceof Error ? error : new Error(String(error)));
          },
        },
        { lastEventId: "evt-35" },
      );
      await Promise.resolve();
      await Promise.resolve();
      vi.runAllTimers();
      await done.promise;
      expect(received).toEqual(["evt-36", "evt-37", "evt-38"]);
    } finally {
      vi.useRealTimers();
    }
  });
});
