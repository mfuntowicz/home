import { describe, expect, test, vi } from "bun:test";
import { takeSetupFields, unifiGatewayEndpoint, watchDiscoveryScan } from "../src/lib/discovery";
import { protocolFixtures } from "../src/lib/fixtures";
import type { Candidate, DiscoveryResponse, SetupFormField } from "../src/lib/types";
import { flushMicrotasks } from "./helpers";

describe("discovered gateway setup", () => {
  const fields: SetupFormField[] = [
    { name: "certificate_sha256", kind: "text", required: true },
    { name: "api_key", kind: "secret", required: true },
  ];

  test("only the provisional UniFi service gets the selected gateway context", () => {
    const candidate: Candidate = {
      id: "route-1", transport: "vendor", integration: "unifi_network",
      service_type: "unifi_default_gateway", instance_name: "Default gateway",
      interface: "lan0", addresses: ["192.168.10.1"], port: 443, expires_mono_ms: 5000,
    };
    expect(unifiGatewayEndpoint(candidate)).toBe("192.168.10.1:443 on lan0");
    expect(unifiGatewayEndpoint({ ...candidate, integration: "unifi_protect" })).toBeNull();
    expect(unifiGatewayEndpoint({ ...candidate, service_type: "_https._tcp" })).toBeNull();
    expect(unifiGatewayEndpoint({ ...candidate, transport: "mdns" })).toBeNull();
  });

  test("submitting consumes the key even when the owner must retry", () => {
    const form = { certificate_sha256: "ab".repeat(32), api_key: "test-value" };
    const input = takeSetupFields(fields, form);
    expect(input.values).toEqual({ certificate_sha256: "ab".repeat(32), api_key: "test-value" });
    expect(() => takeSetupFields(fields, form)).toThrow(/api_key/);
  });

  test("a missing fingerprint clears the key before correcting the form", () => {
    const form = { api_key: "test-value" };
    expect(() => takeSetupFields(fields, form)).toThrow(/certificate_sha256/);
    expect(form).not.toHaveProperty("api_key");
  });
});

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
