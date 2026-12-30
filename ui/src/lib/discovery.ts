import type { HomeClient } from "./api";
import type { Candidate, DiscoveryResponse, PendingLocator, SetupFormField, SetupInput } from "./types";

/** Display only. The controller binds the candidate ID to the selected route. */
export function unifiGatewayEndpoint(candidate: Candidate): string | null {
  if (
    candidate.transport !== "vendor" || candidate.integration !== "unifi_network" ||
    candidate.service_type !== "unifi_default_gateway" || !candidate.interface ||
    candidate.addresses.length !== 1 || candidate.port !== 443
  ) return null;
  return `${candidate.addresses[0]}:${candidate.port} on ${candidate.interface}`;
}

/** Consume secrets on every submit attempt, including local validation failures. */
export function takeSetupFields(
  fields: readonly SetupFormField[],
  current: Record<string, string | boolean>,
): Extract<SetupInput, { type: "fields" }> {
  const values: Record<string, string | boolean> = {};
  try {
    for (const field of fields) {
      const value = current[field.name] ?? (field.kind === "boolean" ? false : "");
      if (value === "") {
        if (field.required) {
          throw new Error(`Field "${field.label ?? field.name}" is required.`);
        }
        // Presence is meaningful: local-only setup must not send empty cloud credentials.
        continue;
      }
      if (field.kind === "enum" && !field.options?.some((option) => option.value === value)) {
        throw new Error(`Choose a valid option for "${field.label ?? field.name}".`);
      }
      values[field.name] = value;
    }
    return { type: "fields", values };
  } finally {
    for (const field of fields) {
      if (field.kind === "secret" || field.kind === "pin") delete current[field.name];
    }
  }
}

export async function setCandidateIgnored(
  client: Pick<HomeClient, "ignoreCandidate" | "getDiscovery">,
  id: string,
  ignored: boolean,
): Promise<DiscoveryResponse> {
  await client.ignoreCandidate(id, ignored);
  return client.getDiscovery();
}

export async function confirmPendingLocator(
  client: Pick<HomeClient, "confirmLocator" | "getDiscovery">,
  { key, interface: network, address, port }: PendingLocator,
): Promise<DiscoveryResponse> {
  await client.confirmLocator({ key, interface: network, address, port });
  return client.getDiscovery();
}

/** One read at a time, immediately and then once per second through the
 * ten-second LAN scan. The server has no endpoint for cancelling a scan. */
export function watchDiscoveryScan(
  client: Pick<HomeClient, "startDiscoveryScan" | "getDiscovery">,
  events: {
    onStart(id: string): void;
    onResults(results: DiscoveryResponse): void;
    onComplete(): void;
    onError(cause: unknown): void;
  },
): () => void {
  const controller = new AbortController();
  const { signal } = controller;
  let cancelTimer: (() => void) | undefined;

  function failed(cause: unknown): void {
    if (!signal.aborted) events.onError(cause);
  }

  async function poll(deadline: number, remaining: number): Promise<void> {
    const results = await client.getDiscovery(signal);
    if (signal.aborted) return;
    events.onResults(results);
    const delay = Math.min(1000, deadline - Date.now());
    if (remaining === 0 || delay <= 0) {
      events.onComplete();
      return;
    }
    const timer = setTimeout(() => void poll(deadline, remaining - 1).catch(failed), delay);
    cancelTimer = () => clearTimeout(timer);
  }

  void client.startDiscoveryScan(signal).then(({ scan_id }) => {
    if (signal.aborted) return;
    events.onStart(scan_id);
    return poll(Date.now() + 10_000, 10);
  }).catch(failed);
  return () => {
    cancelTimer?.();
    controller.abort();
  };
}
