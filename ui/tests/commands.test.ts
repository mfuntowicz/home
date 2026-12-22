import { describe, expect, test } from "bun:test";
import { ApiError, TransportError } from "../src/lib/api";
import {
  buildCommandRequest,
  CommandCoordinator,
  indicatorForCommand,
  type PendingCommand,
} from "../src/lib/commands";
import type { CommandResultEvent } from "../src/lib/types";
import { makeFakeClient } from "./fake-client";

function commandRequest(id = "cmd-1") {
  return buildCommandRequest("lamp-1/main/power", true, "boot-6dd9", "34", id);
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

    const submitted = indicatorForCommand({ ...base, status: "submitted" });
    expect(submitted?.tone).toBe("pending");
    expect(submitted?.blocksTarget).toBe(true);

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

    const event: CommandResultEvent = {
      type: "command_result",
      event_id: "evt-36",
      epoch: "boot-6dd9",
      revision: "36",
      command_id: "cmd-1",
      status: "confirmed",
    };
    const updated = coordinator.applyCommandResult(event);
    expect(updated?.status).toBe("confirmed");
    expect(coordinator.blockingForTarget("lamp-1/main/power")).toBeUndefined();
    expect(coordinator.indicatorForTarget("lamp-1/main/power")?.tone).toBe(
      "success",
    );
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

  test("refreshes an uncertain command through the status endpoint", async () => {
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
        return { command_id: "cmd-1", status: "submitted" };
      },
    });
    const coordinator = new CommandCoordinator(client);
    await coordinator.submit(commandRequest());
    expect(coordinator.indicatorForTarget("lamp-1/main/power")?.tone).toBe(
      "uncertain",
    );
    const refreshed = await coordinator.refresh("cmd-1");
    expect(refreshed?.status).toBe("submitted");
    expect(coordinator.indicatorForTarget("lamp-1/main/power")?.tone).toBe(
      "pending",
    );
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
