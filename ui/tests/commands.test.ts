import { describe, expect, test } from "bun:test";
import { ApiError, TransportError } from "../src/lib/api";
import {
  buildCommandRequest,
  CommandCoordinator,
  indicatorForCommand,
  type PendingCommand,
} from "../src/lib/commands";
import type { CommandResponse, CommandResultEvent, CommandStatus } from "../src/lib/types";
import { makeFakeClient } from "./fake-client";

function commandRequest(id = "cmd-1") {
  return buildCommandRequest("lamp-1/main/power", true, "boot-6dd9", "34", id);
}

function commandResult(status: CommandStatus): CommandResultEvent {
  return {
    type: "command_result",
    event_id: "evt-36",
    epoch: "boot-6dd9",
    revision: "36",
    command_id: "cmd-1",
    status,
  };
}

describe("command indicators", () => {
  test("marks pending and uncertain states explicitly", () => {
    const base: PendingCommand = {
      commandId: "cmd-1",
      target: "lamp-1/main/power",
      value: true,
      status: "submitting",
      message: null,
      uncertain: false,
      createdAtMs: 1,
    };
    const submitting = indicatorForCommand(base);
    expect(submitting?.tone).toBe("pending");
    expect(submitting?.blocksTarget).toBe(true);
    expect(submitting?.terminal).toBe(false);

    const accepted = indicatorForCommand({ ...base, status: "accepted" });
    expect(accepted?.label).toContain("Accepted");
    expect(accepted?.blocksTarget).toBe(true);
    expect(accepted?.requiresStatusCheck).toBe(true);

    const submitted = indicatorForCommand({ ...base, status: "submitted" });
    expect(submitted?.tone).toBe("pending");
    expect(submitted?.blocksTarget).toBe(true);
    expect(submitted?.requiresStatusCheck).toBe(true);

    const unknown = indicatorForCommand({ ...base, status: "unknown" });
    expect(unknown?.tone).toBe("uncertain");
    expect(unknown?.requiresStatusCheck).toBe(true);
    expect(unknown?.blocksTarget).toBe(true);
    expect(unknown?.terminal).toBe(false);

    const assumed = indicatorForCommand({ ...base, status: "assumed" });
    expect(assumed?.tone).toBe("uncertain");
    expect(assumed?.terminal).toBe(true);
    expect(assumed?.blocksTarget).toBe(false);

    const confirmed = indicatorForCommand({ ...base, status: "confirmed" });
    expect(confirmed?.tone).toBe("success");
    expect(confirmed?.terminal).toBe(true);

    for (const status of ["failed", "rejected", "expired", "conflict"] as const) {
      const indicator = indicatorForCommand({ ...base, status });
      expect(indicator?.tone).toBe("error");
      expect(indicator?.terminal).toBe(true);
    }
    expect(indicatorForCommand(undefined)).toBeNull();
  });
});

describe("command coordinator", () => {
  test("tracks accepted commands as pending until confirmation arrives", async () => {
    let postCalls = 0;
    const client = makeFakeClient({
      async postCommand(request) {
        postCalls += 1;
        expect(request.command_id).toBe("cmd-1");
        return { command_id: request.command_id, status: "accepted" };
      },
    });
    const changes: string[] = [];
    const coordinator = new CommandCoordinator(client, {
      onChange(command) {
        changes.push(command.status);
      },
    });
    const command = await coordinator.submit(commandRequest());
    expect(postCalls).toBe(1);
    expect(changes).toEqual(["submitting", "accepted"]);
    expect(command.status).toBe("accepted");
    expect(coordinator.blockingForTarget("lamp-1/main/power")?.commandId).toBe(
      "cmd-1",
    );
    expect(coordinator.indicatorForTarget("lamp-1/main/power")?.tone).toBe(
      "pending",
    );

    const updated = coordinator.applyCommandResult(commandResult("confirmed"));
    expect(updated?.status).toBe("confirmed");
    expect(coordinator.blockingForTarget("lamp-1/main/power")).toBeUndefined();
    expect(coordinator.indicatorForTarget("lamp-1/main/power")?.tone).toBe(
      "success",
    );
  });

  test("a delayed POST cannot undo a result already received by SSE", async () => {
    for (const status of ["confirmed", "unknown", "submitted"] as const) {
      const post = Promise.withResolvers<CommandResponse>();
      const coordinator = new CommandCoordinator(makeFakeClient({ postCommand: () => post.promise }));
      const pending = coordinator.submit(commandRequest());
      const latest = coordinator.applyCommandResult(commandResult(status));
      post.resolve({ command_id: "cmd-1", status: "accepted" });
      expect(await pending).toBe(latest!);
      expect(coordinator.commands.get("cmd-1")?.status).toBe(status);
      expect(coordinator.indicatorForTarget(commandRequest().target)?.blocksTarget).toBe(status !== "confirmed");
    }
  });

  test("lost acknowledgement lookup and failed status checks preserve a newer SSE result", async () => {
    const get = Promise.withResolvers<CommandResponse>();
    const started = Promise.withResolvers<void>();
    const coordinator = new CommandCoordinator(makeFakeClient({
      async postCommand() { throw new TransportError("ack lost"); },
      getCommand() {
        started.resolve();
        return get.promise;
      },
    }));
    const pending = coordinator.submit(commandRequest());
    await started.promise;
    const refresh = coordinator.refresh("cmd-1");
    const latest = coordinator.applyCommandResult(commandResult("confirmed"));
    get.reject(new TransportError("disconnected"));
    expect(await pending).toBe(latest!);
    expect(await refresh).toBe(latest);
    expect(coordinator.blockingForTarget(commandRequest().target)).toBeUndefined();
  });

  test("a successful but stale status poll and replayed intermediate cannot undo confirmation", async () => {
    const get = Promise.withResolvers<CommandResponse>();
    const coordinator = new CommandCoordinator(makeFakeClient({
      async postCommand() { return { command_id: "cmd-1", status: "accepted" }; },
      getCommand: () => get.promise,
    }));
    await coordinator.submit(commandRequest());
    const refresh = coordinator.refresh("cmd-1");
    coordinator.applyCommandResult(commandResult("confirmed"));
    get.resolve({ command_id: "cmd-1", status: "submitted" });
    expect((await refresh)?.status).toBe("confirmed");
    expect(coordinator.applyCommandResult(commandResult("accepted"))?.status).toBe("confirmed");
  });

  test("stream reconciliation fetches unresolved IDs, never replays their effects", async () => {
    const requests: string[] = [];
    const coordinator = new CommandCoordinator(makeFakeClient({
      async postCommand({ command_id }) {
        requests.push(`post:${command_id}`);
        return { command_id, status: command_id === "1" ? "accepted" : "submitted" };
      },
      async getCommand(command_id) {
        requests.push(`get:${command_id}`);
        return { command_id, status: "confirmed" };
      },
    }));
    await coordinator.submit(commandRequest("1"));
    await coordinator.submit({ ...commandRequest("2"), target: "another" });
    await coordinator.reconcilePending();
    await coordinator.reconcilePending();
    expect(requests).toEqual(["post:1", "post:2", "get:1", "get:2"]);
    expect(coordinator.blockingForTarget(commandRequest().target)).toBeUndefined();
    expect(coordinator.blockingForTarget("another")).toBeUndefined();
  });

  test("reports unknown delivery as uncertain without replaying blindly", async () => {
    const client = makeFakeClient({
      async postCommand() {
        return { command_id: "cmd-1", status: "unknown" };
      },
    });
    const coordinator = new CommandCoordinator(client);
    const command = await coordinator.submit(commandRequest());
    expect(command.status).toBe("unknown");
    expect(command.uncertain).toBe(true);
    const indicator = coordinator.indicatorForTarget("lamp-1/main/power");
    expect(indicator?.requiresStatusCheck).toBe(true);
    expect(indicator?.tone).toBe("uncertain");
    expect(coordinator.blockingForTarget("lamp-1/main/power")?.commandId).toBe(
      "cmd-1",
    );
  });

  test("queries the existing command ID when acknowledgement is lost", async () => {
    const queriedIds: string[] = [];
    let postCalls = 0;
    const client = makeFakeClient({
      async postCommand() {
        postCalls += 1;
        throw new TransportError("connection reset");
      },
      async getCommand(id) {
        queriedIds.push(id);
        return { command_id: id, status: "confirmed" };
      },
    });
    const coordinator = new CommandCoordinator(client);
    const command = await coordinator.submit(commandRequest());
    expect(postCalls).toBe(1);
    expect(queriedIds).toEqual(["cmd-1"]);
    expect(command.status).toBe("confirmed");
    expect(command.uncertain).toBe(false);
    expect(coordinator.blockingForTarget("lamp-1/main/power")).toBeUndefined();
  });

  test("marks status unknown when both acknowledgement and status query fail", async () => {
    let postCalls = 0;
    let getCalls = 0;
    const client = makeFakeClient({
      async postCommand() {
        postCalls += 1;
        throw new TransportError("connection reset");
      },
      async getCommand() {
        getCalls += 1;
        throw new TransportError("still offline");
      },
    });
    const coordinator = new CommandCoordinator(client);
    const command = await coordinator.submit(commandRequest());
    expect(postCalls).toBe(1);
    expect(getCalls).toBe(1);
    expect(command.status).toBe("unknown");
    expect(command.uncertain).toBe(true);
    expect(command.message).toContain("Check status");
    expect(coordinator.blockingForTarget("lamp-1/main/power")).toBeDefined();
  });

  test("uncertainty survives intermediate status checks until there is a terminal outcome", async () => {
    let getCalls = 0;
    const client = makeFakeClient({
      async postCommand() {
        throw new TransportError("connection reset");
      },
      async getCommand() {
        getCalls += 1;
        if (getCalls === 1) {
          throw new TransportError("still offline");
        }
        return { command_id: "cmd-1", status: getCalls === 2 ? "submitted" : "confirmed" };
      },
    });
    const coordinator = new CommandCoordinator(client);
    await coordinator.submit(commandRequest());
    expect(coordinator.indicatorForTarget("lamp-1/main/power")?.tone).toBe(
      "uncertain",
    );
    const refreshed = await coordinator.refresh("cmd-1");
    expect(refreshed?.status).toBe("unknown");
    expect(coordinator.applyCommandResult(commandResult("accepted"))?.uncertain).toBe(true);
    expect((await coordinator.refresh("cmd-1"))?.status).toBe("confirmed");
    expect(coordinator.blockingForTarget(commandRequest().target)).toBeUndefined();
  });

  test("maps API errors without querying the command ID again", async () => {
    const errorBody = {
      code: "conflict",
      request_id: "req-1",
      message: "The target revision conflicts.",
      retryable: false,
    };
    let getCalls = 0;
    const client = makeFakeClient({
      async postCommand() {
        throw new ApiError(409, errorBody);
      },
      async getCommand() {
        getCalls += 1;
        return { command_id: "cmd-1", status: "confirmed" };
      },
    });
    const coordinator = new CommandCoordinator(client);
    const conflict = await coordinator.submit(commandRequest());
    expect(conflict.status).toBe("conflict");
    expect(conflict.message).toBe(errorBody.message);
    expect(getCalls).toBe(0);

    const rejectedClient = makeFakeClient({
      async postCommand() {
        throw new ApiError(422, {
          code: "invalid_value",
          request_id: "req-2",
          message: "Invalid value.",
          retryable: false,
        });
      },
    });
    const rejected = await new CommandCoordinator(rejectedClient).submit(
      commandRequest("cmd-2"),
    );
    expect(rejected.status).toBe("rejected");

    const unavailableClient = makeFakeClient({
      async postCommand() {
        throw new ApiError(503, {
          code: "unavailable",
          request_id: "req-3",
          message: "Busy.",
          retryable: true,
        });
      },
    });
    const unavailable = await new CommandCoordinator(unavailableClient).submit(
      commandRequest("cmd-3"),
    );
    expect(unavailable.status).toBe("failed");
  });

  test("validates command requests before network access", async () => {
    expect(() =>
      buildCommandRequest("lamp/main/power", true, "", "34", "cmd-x"),
    ).toThrow(/expected non-empty string/);
    expect(typeof commandRequest().command_id).toBe("string");
  });
});
