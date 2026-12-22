import { describe, expect, test } from "bun:test";
import type {
  EventHandlers,
  EventSubscription,
  OpenEventsOptions,
} from "../src/lib/api";
import { StreamController, type Scheduler, type StreamStatus } from "../src/lib/stream";
import type { SnapshotResponse, SseEvent } from "../src/lib/types";
import { flushMicrotasks } from "./helpers";

interface OpenedStream {
  handlers: EventHandlers;
  options: OpenEventsOptions | undefined;
  closed: boolean;
}

interface FakeScheduler {
  scheduler: Scheduler;
  pendingCount(): number;
  nextDelay(): number | null;
  runNext(): boolean;
}

function makeScheduler(): FakeScheduler {
  const tasks: Array<{
    delay: number;
    fn: () => void;
    cancelled: boolean;
  }> = [];
  const scheduler: Scheduler = {
    setTimeout(fn, delay) {
      const task = { delay, fn, cancelled: false };
      tasks.push(task);
      return () => {
        task.cancelled = true;
      };
    },
  };
  return {
    scheduler,
    pendingCount() {
      return tasks.filter((task) => !task.cancelled).length;
    },
    nextDelay() {
      const task = tasks.find((item) => !item.cancelled);
      return task ? task.delay : null;
    },
    runNext() {
      const task = tasks.shift();
      if (!task || task.cancelled) {
        return false;
      }
      task.fn();
      return true;
    },
  };
}

function snapshot(epoch = "boot-6dd9", revision = "34"): SnapshotResponse {
  return {
    epoch,
    revision,
    areas: [],
    devices: [],
    descriptors: [],
    observations: [],
  };
}

function deltaEvent(
  epoch: string,
  revision: string,
  eventId = `evt-${revision}`,
): SseEvent {
  return {
    type: "delta",
    event_id: eventId,
    epoch,
    revision,
    changes: [
      {
        type: "observation",
        target: "dev/main/brightness",
        device_id: "dev",
        value: 60,
        quality: "confirmed",
        observed_utc_ms: 1766352000000,
        revision,
      },
    ],
  };
}

function setupStream(
  snapshots: Array<SnapshotResponse | Error | Promise<SnapshotResponse>>,
  options: { maxReconnectAttempts?: number } = {},
) {
  const scheduler = makeScheduler();
  const opened: OpenedStream[] = [];
  const received: SseEvent[] = [];
  const appliedSnapshots: SnapshotResponse[] = [];
  const statuses: StreamStatus[] = [];
  let getSnapshotCalls = 0;
  const client = {
    async getSnapshot(): Promise<SnapshotResponse> {
      getSnapshotCalls += 1;
      const next = snapshots.shift();
      if (next === undefined) {
        throw new Error("no snapshot configured");
      }
      if (next instanceof Error) {
        throw next;
      }
      return await next;
    },
    openEvents(
      handlers: EventHandlers,
      openOptions?: OpenEventsOptions,
    ): EventSubscription {
      const stream: OpenedStream = {
        handlers,
        options: openOptions,
        closed: false,
      };
      opened.push(stream);
      return {
        close() {
          stream.closed = true;
        },
      };
    },
  };
  const controller = new StreamController({
    client,
    onSnapshot: (value) => appliedSnapshots.push(value),
    onEvent: (event) => received.push(event),
    onStatus: (status) => statuses.push(status),
    scheduler: scheduler.scheduler,
    now: () => 5000,
    ...(options.maxReconnectAttempts !== undefined
      ? { maxReconnectAttempts: options.maxReconnectAttempts }
      : {}),
  });
  return {
    controller,
    scheduler,
    opened,
    received,
    appliedSnapshots,
    statuses,
    async open(index = opened.length - 1) {
      opened[index]!.handlers.onOpen?.();
      await flushMicrotasks();
    },
    getSnapshotCalls: () => getSnapshotCalls,
  };
}

describe("StreamController", () => {
  test("subscribes before capturing the baseline, buffering intervening state and results once", async () => {
    const baseline = Promise.withResolvers<SnapshotResponse>();
    const harness = setupStream([baseline.promise]);
    harness.controller.start();
    await flushMicrotasks();
    expect(harness.getSnapshotCalls()).toBe(0);
    await harness.open();
    expect(harness.getSnapshotCalls()).toBe(1);
    const stream = harness.opened[0]!.handlers;
    const state = deltaEvent("boot-6dd9", "35");
    const result: SseEvent = {
      type: "command_result", epoch: state.epoch, revision: state.revision,
      event_id: "evt-36", command_id: "cmd-1", status: "confirmed",
    };
    // The server already captured revision 34, but its response is in flight.
    baseline.resolve(snapshot());
    stream.onEvent(state, state.event_id);
    stream.onEvent(state, state.event_id);
    stream.onEvent(result, result.event_id);
    expect(harness.received).toEqual([]);
    expect(harness.controller.statusSnapshot().stale).toBe(true);
    await flushMicrotasks();
    expect(harness.appliedSnapshots).toEqual([snapshot()]);
    expect(harness.received).toEqual([state, result]);
    expect(harness.controller.statusSnapshot()).toMatchObject({
      phase: "live", stale: false, lastEventId: "evt-36", revision: "35",
    });
  });

  test("a reconnect without a cursor needs a new baseline, and ignores a late abandoned response", async () => {
    const late = Promise.withResolvers<SnapshotResponse>();
    const harness = setupStream([snapshot(), late.promise, snapshot("boot-6dd9", "42")]);
    harness.controller.start();
    await harness.open();
    harness.opened[0]!.handlers.onClose?.();
    expect(harness.scheduler.runNext()).toBe(true);
    await harness.open();
    expect(harness.controller.statusSnapshot().stale).toBe(true);
    harness.opened[1]!.handlers.onEvent(deltaEvent("boot-6dd9", "36"), "evt-36");
    harness.opened[1]!.handlers.onClose?.();
    expect(harness.scheduler.runNext()).toBe(true);
    await harness.open();
    late.resolve(snapshot("boot-6dd9", "35"));
    await flushMicrotasks();
    expect(harness.received).toEqual([]);
    expect(harness.appliedSnapshots.map((s) => s.revision)).toEqual(["34", "42"]);
    expect(harness.controller.statusSnapshot()).toMatchObject({ stale: false, revision: "42" });
  });

  test("a resync advances the cursor across inventory or epoch replacements without replay loops", async () => {
    for (const epoch of ["boot-6dd9", "boot-new"]) {
      const harness = setupStream([snapshot(), snapshot(epoch, "41")]);
      harness.controller.start();
      await harness.open();
      const first = harness.opened[0]!;
      first.handlers.onEvent(deltaEvent("boot-6dd9", "35"), "evt-35");
      const marker: SseEvent = { type: "resync", epoch, revision: "40", event_id: "evt-36" };
      first.handlers.onEvent(marker, marker.event_id);
      expect(first.closed).toBe(true);
      expect(harness.controller.statusSnapshot()).toMatchObject({
        stale: true, epoch, revision: "40", lastEventId: marker.event_id,
      });
      const resumed = harness.opened[1]!;
      expect(resumed.options?.lastEventId).toBe(marker.event_id);
      resumed.handlers.onOpen?.();
      resumed.handlers.onEvent(marker, marker.event_id);
      resumed.handlers.onEvent(deltaEvent(epoch, "42", "evt-37"), "evt-37");
      await flushMicrotasks();
      expect(harness.getSnapshotCalls()).toBe(2);
      expect(harness.appliedSnapshots.at(-1)).toEqual(snapshot(epoch, "41"));
      expect(harness.received.map((e) => e.event_id)).toEqual(["evt-35", "evt-37"]);
      expect(harness.controller.statusSnapshot()).toMatchObject({
        phase: "live", stale: false, lastEventId: "evt-37", revision: "42", epoch,
      });
    }
  });

  test("a high-water resync marker bridges evicted events without retrying the old cursor", async () => {
    const epoch = "boot-6dd9";
    const harness = setupStream([snapshot(), snapshot(epoch, "80")]);
    harness.controller.start();
    await harness.open();
    const first = harness.opened[0]!.handlers;
    first.onEvent(deltaEvent(epoch, "35", "evt-5"), "evt-5");
    first.onClose?.();
    expect(harness.scheduler.runNext()).toBe(true);
    await harness.open();
    const replay = harness.opened[1]!;
    expect(replay.options?.lastEventId).toBe("evt-5");
    const marker: SseEvent = { type: "resync", epoch, revision: "80", event_id: "evt-300" };
    replay.handlers.onEvent(marker, marker.event_id);
    expect(harness.controller.statusSnapshot()).toMatchObject({
      stale: true, epoch, revision: "80", lastEventId: "evt-300",
    });
    const resumed = harness.opened[2]!;
    expect(resumed.options?.lastEventId).toBe("evt-300");
    await harness.open();
    resumed.handlers.onEvent(marker, marker.event_id);
    resumed.handlers.onEvent(deltaEvent(epoch, "81", "evt-301"), "evt-301");
    expect(harness.appliedSnapshots.at(-1)).toEqual(snapshot(epoch, "80"));
    expect(harness.received.map((event) => event.event_id)).toEqual(["evt-5", "evt-301"]);
    expect(harness.controller.statusSnapshot()).toMatchObject({
      phase: "live", stale: false, lastEventId: "evt-301", revision: "81",
    });
  });

  test("a slow baseline cannot grow the buffer indefinitely or publish an incomplete replay", async () => {
    const slow = Promise.withResolvers<SnapshotResponse>();
    const harness = setupStream([slow.promise, snapshot("boot-6dd9", "400")]);
    harness.controller.start();
    await harness.open();
    const first = harness.opened[0]!;
    for (let i = 1; i <= 300; i += 1) {
      first.handlers.onEvent(deltaEvent("boot-6dd9", String(i)), `evt-${i}`);
    }
    expect(first.closed).toBe(true);
    expect(harness.controller.statusSnapshot().stale).toBe(true);
    expect(harness.scheduler.runNext()).toBe(true);
    await harness.open();
    slow.resolve(snapshot());
    await flushMicrotasks();
    expect(harness.received).toEqual([]);
    expect(harness.appliedSnapshots).toEqual([snapshot("boot-6dd9", "400")]);
  });

  test("orders by event ID and delivers every same-revision state and command update", async () => {
    const harness = setupStream([snapshot()]);
    harness.controller.start();
    await flushMicrotasks();
    expect(harness.opened).toHaveLength(1);
    expect(harness.opened[0]!.options?.lastEventId ?? null).toBeNull();
    expect(harness.controller.statusSnapshot().stale).toBe(true);
    expect(harness.controller.statusSnapshot().phase).toBe("connecting");

    await harness.open();
    expect(harness.getSnapshotCalls()).toBe(1);
    expect(harness.controller.statusSnapshot()).toEqual({
      phase: "live",
      stale: false,
      epoch: "boot-6dd9",
      revision: "34",
      lastEventId: null,
      lastSyncAtMs: 5000,
      lastError: null,
    });

    const stream = harness.opened[0]!.handlers;
    const first = deltaEvent("boot-6dd9", "34", "evt-99");
    const result: SseEvent = {
      type: "command_result",
      event_id: "evt-100",
      epoch: "boot-6dd9",
      revision: "34",
      command_id: "cmd-1",
      status: "confirmed",
    };
    const availability: SseEvent = {
      type: "availability",
      event_id: "evt-101",
      epoch: "boot-6dd9",
      revision: "34",
      device_id: "dev",
      available: false,
    };
    for (const event of [first, result, availability]) {
      stream.onEvent(event, event.event_id);
      expect(harness.controller.statusSnapshot().lastEventId).toBe(event.event_id);
    }
    stream.onEvent(availability, availability.event_id);
    stream.onEvent(deltaEvent("boot-6dd9", "400", "evt-99"), "evt-99");
    expect(harness.received).toEqual([first, result, availability]);
    expect(harness.controller.statusSnapshot().lastEventId).toBe("evt-101");

    const jump = deltaEvent("boot-6dd9", "900", "evt-102");
    const lower = deltaEvent("boot-6dd9", "5", "evt-103");
    stream.onEvent(jump, jump.event_id);
    stream.onEvent(lower, lower.event_id);
    expect(harness.received).toEqual([first, result, availability, jump, lower]);
    expect(harness.controller.statusSnapshot()).toMatchObject({
      revision: "5",
      lastEventId: "evt-103",
      stale: false,
    });
    expect(harness.getSnapshotCalls()).toBe(1);
  });

  test("resyncs a mid-stream ID gap and resumes ring replay from the last accepted ID", async () => {
    const fallback = Promise.withResolvers<SnapshotResponse>();
    const harness = setupStream([snapshot(), fallback.promise]);
    harness.controller.start();
    await harness.open();
    const first = harness.opened[0]!;
    first.handlers.onEvent(deltaEvent("boot-6dd9", "35"), "evt-35");

    first.handlers.onEvent(deltaEvent("boot-6dd9", "36", "evt-37"), "evt-37");
    expect(first.closed).toBe(true);
    expect(harness.controller.statusSnapshot().stale).toBe(true);
    expect(harness.controller.statusSnapshot().phase).toBe("stale");
    expect(harness.received).toHaveLength(1);
    expect(harness.opened[1]!.options?.lastEventId).toBe("evt-35");
    await harness.open();
    expect(harness.controller.statusSnapshot().stale).toBe(true);
    expect(harness.getSnapshotCalls()).toBe(2);

    fallback.resolve(snapshot("boot-6dd9", "40"));
    await flushMicrotasks();
    expect(harness.appliedSnapshots).toHaveLength(2);
    expect(harness.appliedSnapshots[1]!.revision).toBe("40");
    expect(harness.opened).toHaveLength(2);
    expect(harness.controller.statusSnapshot().stale).toBe(false);
    expect(harness.controller.statusSnapshot().revision).toBe("40");

    const replay = harness.opened[1]!.handlers;
    replay.onEvent(deltaEvent("boot-6dd9", "40", "evt-35"), "evt-35");
    expect(harness.received).toHaveLength(1);
    replay.onEvent(deltaEvent("boot-6dd9", "35", "evt-36"), "evt-36");
    replay.onEvent(deltaEvent("boot-6dd9", "40", "evt-37"), "evt-37");
    expect(harness.received.map((event) => event.event_id)).toEqual([
      "evt-35", "evt-36", "evt-37",
    ]);
    expect(harness.controller.statusSnapshot().lastEventId).toBe("evt-37");
    expect(harness.getSnapshotCalls()).toBe(2);
  });

  test("a stale cursor can resume at the server's first full-state delta, then requires contiguous IDs", async () => {
    const harness = setupStream([snapshot(), snapshot(), snapshot()]);
    harness.controller.start();
    await harness.open();
    const first = harness.opened[0]!.handlers;
    first.onEvent(deltaEvent("boot-6dd9", "34", "evt-1"), "evt-1");
    first.onEvent(deltaEvent("boot-6dd9", "34", "evt-5"), "evt-5");
    await flushMicrotasks();
    const resumed = harness.opened[1]!;
    expect(resumed.options?.lastEventId).toBe("evt-1");
    await harness.open();
    resumed.handlers.onEvent(deltaEvent("boot-6dd9", "34", "evt-50"), "evt-50");
    resumed.handlers.onEvent(deltaEvent("boot-6dd9", "34", "evt-51"), "evt-51");
    expect(harness.received.map((event) => event.event_id)).toEqual([
      "evt-1", "evt-50", "evt-51",
    ]);
    resumed.handlers.onEvent(deltaEvent("boot-6dd9", "34", "evt-53"), "evt-53");
    expect(resumed.closed).toBe(true);
    await flushMicrotasks();
    expect(harness.opened[2]!.options?.lastEventId).toBe("evt-51");
  });

  test("consecutive gaps without a fallback delta discard the stale cursor after a second snapshot", async () => {
    const harness = setupStream([snapshot(), snapshot(), snapshot()]);
    harness.controller.start();
    await harness.open();
    const first = harness.opened[0]!.handlers;
    first.onEvent(deltaEvent("boot-6dd9", "34", "evt-1"), "evt-1");
    const gap: SseEvent = {
      type: "availability",
      event_id: "evt-10",
      epoch: "boot-6dd9",
      revision: "34",
      device_id: "dev",
      available: false,
    };
    first.onEvent(gap, gap.event_id);
    await flushMicrotasks();
    expect(harness.opened[1]!.options?.lastEventId).toBe("evt-1");
    await harness.open();
    harness.opened[1]!.handlers.onEvent(gap, gap.event_id);
    await flushMicrotasks();
    expect(harness.opened[2]!.options?.lastEventId).toBeNull();
    await harness.open();
    harness.opened[2]!.handlers.onEvent(gap, gap.event_id);
    expect(harness.received.map((event) => event.event_id)).toEqual(["evt-1", "evt-10"]);
    expect(harness.getSnapshotCalls()).toBe(3);
  });

  test("preserves IDs above the safe integer range and resyncs malformed cursors", async () => {
    const harness = setupStream([snapshot(), snapshot()]);
    harness.controller.start();
    await harness.open();
    const stream = harness.opened[0]!.handlers;
    for (const id of ["evt-9007199254740992", "evt-9007199254740993"]) {
      stream.onEvent(deltaEvent("boot-6dd9", "34", id), id);
    }
    expect(harness.received).toHaveLength(2);
    stream.onEvent(deltaEvent("boot-6dd9", "35", "evt-01"), "evt-01");
    expect(harness.opened[0]!.closed).toBe(true);
    await flushMicrotasks();
    expect(harness.opened[1]!.options?.lastEventId).toBe("evt-9007199254740993");
  });

  test("resets Last-Event-ID when the stream epoch changes", async () => {
    const harness = setupStream([
      snapshot(),
      snapshot("boot-7777", "1"),
    ]);
    harness.controller.start();
    await harness.open();
    const first = harness.opened[0]!;
    first.handlers.onEvent(deltaEvent("boot-6dd9", "35"), "evt-35");

    first.handlers.onEvent(deltaEvent("boot-7777", "1", "evt-1"), "evt-1");
    expect(first.closed).toBe(true);
    expect(harness.controller.statusSnapshot().stale).toBe(true);
    await flushMicrotasks();
    expect(harness.opened).toHaveLength(2);
    expect(harness.opened[1]!.options?.lastEventId ?? null).toBeNull();
    await harness.open();
    expect(harness.controller.statusSnapshot()).toMatchObject({
      phase: "live",
      stale: false,
      epoch: "boot-7777",
      revision: "1",
      lastEventId: null,
    });
    harness.opened[1]!.handlers.onEvent(deltaEvent("boot-7777", "1", "evt-1"), "evt-1");
    expect(harness.controller.statusSnapshot().lastEventId).toBe("evt-1");
  });

  test("reconnects with Last-Event-ID and keeps the snapshot stale until open", async () => {
    const harness = setupStream([snapshot()]);
    harness.controller.start();
    await harness.open();
    const first = harness.opened[0]!;
    first.handlers.onEvent(deltaEvent("boot-6dd9", "35"), "evt-35");

    first.handlers.onClose?.();
    expect(first.closed).toBe(true);
    expect(harness.controller.statusSnapshot().stale).toBe(true);
    expect(harness.controller.statusSnapshot().phase).toBe("stale");
    expect(harness.scheduler.pendingCount()).toBe(1);
    expect(harness.scheduler.nextDelay()).toBe(1000);

    expect(harness.scheduler.runNext()).toBe(true);
    expect(harness.opened).toHaveLength(2);
    expect(harness.opened[1]!.options?.lastEventId).toBe("evt-35");
    expect(harness.controller.statusSnapshot().stale).toBe(true);
    harness.opened[1]!.handlers.onOpen?.();
    expect(harness.controller.statusSnapshot().stale).toBe(false);
    expect(harness.controller.statusSnapshot().phase).toBe("live");
  });

  test("falls back to a snapshot after exhausting reconnect attempts", async () => {
    const harness = setupStream([snapshot(), snapshot("boot-6dd9", "50")], {
      maxReconnectAttempts: 1,
    });
    harness.controller.start();
    await harness.open();
    const first = harness.opened[0]!;
    first.handlers.onEvent(deltaEvent("boot-6dd9", "35"), "evt-35");
    first.handlers.onClose?.();
    expect(harness.scheduler.runNext()).toBe(true);
    expect(harness.opened).toHaveLength(2);

    harness.opened[1]!.handlers.onClose?.();
    await flushMicrotasks();
    expect(harness.opened).toHaveLength(3);
    expect(harness.controller.statusSnapshot().stale).toBe(true);
    await harness.open();
    expect(harness.getSnapshotCalls()).toBe(2);
    expect(harness.controller.statusSnapshot().revision).toBe("50");
    expect(harness.controller.statusSnapshot().stale).toBe(false);
  });

  test("stays stale and retries when snapshot fallback fails", async () => {
    const harness = setupStream([
      snapshot(),
      new Error("board offline"),
      snapshot("boot-6dd9", "60"),
    ]);
    harness.controller.start();
    await harness.open();
    const first = harness.opened[0]!;
    first.handlers.onEvent(deltaEvent("boot-6dd9", "35"), "evt-35");

    first.handlers.onEvent(deltaEvent("boot-6dd9", "37"), "evt-37");
    await harness.open();
    expect(harness.controller.statusSnapshot().stale).toBe(true);
    expect(harness.controller.statusSnapshot().lastError).toBe("board offline");
    expect(harness.opened[1]!.closed).toBe(true);
    expect(harness.scheduler.pendingCount()).toBe(1);

    expect(harness.scheduler.runNext()).toBe(true);
    expect(harness.opened).toHaveLength(3);
    expect(harness.opened[2]!.options?.lastEventId).toBe("evt-35");
    expect(harness.controller.statusSnapshot().stale).toBe(true);
    await harness.open();
    expect(harness.getSnapshotCalls()).toBe(3);
    expect(harness.controller.statusSnapshot().stale).toBe(false);
  });

  test("retries the initial snapshot and stays view-only until live", async () => {
    const harness = setupStream([
      new Error("initial failure"),
      snapshot(),
    ]);
    harness.controller.start();
    await harness.open();
    expect(harness.controller.statusSnapshot().stale).toBe(true);
    expect(harness.controller.statusSnapshot().lastError).toBe(
      "initial failure",
    );
    expect(harness.opened[0]!.closed).toBe(true);
    expect(harness.scheduler.pendingCount()).toBe(1);
    expect(harness.scheduler.runNext()).toBe(true);
    await flushMicrotasks();
    expect(harness.opened).toHaveLength(2);
    expect(harness.controller.statusSnapshot().stale).toBe(true);
    await harness.open();
    expect(harness.controller.statusSnapshot().stale).toBe(false);
  });

  test("stops cleanly and ignores late callbacks", async () => {
    const harness = setupStream([snapshot()]);
    harness.controller.start();
    await harness.open();
    const first = harness.opened[0]!;
    first.handlers.onClose?.();
    expect(harness.scheduler.pendingCount()).toBe(1);
    harness.controller.stop();
    expect(first.closed).toBe(true);
    expect(harness.scheduler.pendingCount()).toBe(0);
    expect(harness.controller.statusSnapshot().phase).toBe("stopped");
    expect(harness.controller.statusSnapshot().stale).toBe(true);

    first.handlers.onEvent(deltaEvent("boot-6dd9", "35"), "evt-35");
    first.handlers.onOpen?.();
    expect(harness.received).toHaveLength(0);
    expect(harness.controller.statusSnapshot().phase).toBe("stopped");
  });
});
