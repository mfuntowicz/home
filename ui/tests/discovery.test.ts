import { describe, expect, test, vi } from "bun:test";
import { watchDiscoveryScan } from "../src/lib/discovery";
import { protocolFixtures } from "../src/lib/fixtures";
import type { DiscoveryResponse } from "../src/lib/types";
import { flushMicrotasks } from "./helpers";

function watch(getDiscovery: (signal?: AbortSignal) => Promise<DiscoveryResponse>) {
  const events: string[] = [];
  const cancel = watchDiscoveryScan({
    async startDiscoveryScan() { return { scan_id: "scan-1" }; },
    getDiscovery,
  }, {
    onStart: (id) => events.push(id),
    onResults: (snapshot) => events.push(snapshot.candidates[0]?.id ?? "none"),
    onComplete: () => events.push("done"),
    onError: () => events.push("failed"),
  });
  return { cancel, events };
}

describe("discovery scan refresh", () => {
  test("publishes candidates incrementally and stops after the bounded scan", async () => {
    vi.useFakeTimers();
    try {
      let reads = 0;
      const { events } = watch(async () => ++reads === 1
        ? { candidates: [], ignored: [] } : protocolFixtures.discovery);
      await flushMicrotasks();
      expect(events).toEqual(["scan-1", "none"]);
      for (let second = 1; second <= 10; second++) {
        vi.advanceTimersByTime(1000);
        await flushMicrotasks();
      }
      expect(events[2]).toBe(protocolFixtures.discovery.candidates[0]!.id);
      expect(events.at(-1)).toBe("done");
      vi.advanceTimersByTime(60_000);
      await flushMicrotasks();
      expect(reads).toBe(11);
    } finally {
      vi.useRealTimers();
    }
  });

  test("cancellation aborts the pending request, discards late results and prevents another poll", async () => {
    vi.useFakeTimers();
    try {
      const pending = Promise.withResolvers<DiscoveryResponse>();
      const signals: AbortSignal[] = [];
      const { events, cancel } = watch(async (signal) => {
        signals.push(signal!);
        return pending.promise;
      });
      await flushMicrotasks();
      vi.advanceTimersByTime(2000);
      expect(signals).toHaveLength(1);
      cancel();
      expect(signals[0]!.aborted).toBe(true);
      pending.resolve(protocolFixtures.discovery);
      await flushMicrotasks();
      vi.runAllTimers();
      await flushMicrotasks();
      expect(signals).toHaveLength(1);
      expect(events).toEqual(["scan-1"]);
    } finally {
      vi.useRealTimers();
    }
  });

  test("a failed refresh ends the scan without an implicit retry", async () => {
    const { events } = watch(async () => { throw new Error("offline"); });
    await flushMicrotasks();
    expect(events).toEqual(["scan-1", "failed"]);
  });
});
