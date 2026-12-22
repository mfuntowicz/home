import type { EventHandlers, HomeClient } from "./api";
import type { StreamPhase } from "./dashboard";
import { MAX_I64, type SnapshotResponse, type SseEvent } from "./types";

export interface StreamStatus {
  phase: StreamPhase;
  stale: boolean;
  epoch: string;
  revision: string;
  lastEventId: string | null;
  lastSyncAtMs: number | null;
  lastError: string | null;
}

export interface Scheduler {
  setTimeout(handler: () => void, delayMs: number): () => void;
}

export interface StreamControllerOptions {
  client: Pick<HomeClient, "getSnapshot" | "openEvents">;
  onSnapshot(snapshot: SnapshotResponse): void;
  onEvent(event: SseEvent): void;
  onStatus(status: StreamStatus): void;
  scheduler?: Scheduler;
  now?: () => number;
  maxReconnectAttempts?: number;
  reconnectDelayMs?: (attempt: number) => number;
}

const DEFAULT_MAX_RECONNECT_ATTEMPTS = 3;
const MAX_BUFFERED_EVENTS = 256;

function defaultScheduler(): Scheduler {
  return {
    setTimeout(handler, delayMs) {
      const handle = setTimeout(handler, delayMs);
      return () => clearTimeout(handle);
    },
  };
}

function defaultReconnectDelay(attempt: number): number {
  return Math.min(1000 * 2 ** (attempt - 1), 15000);
}

function errorMessage(error: unknown): string {
  if (error instanceof Error) {
    return error.message;
  }
  return "Unknown stream error";
}

/**
 * Coordinates the initial snapshot, live SSE events, Last-Event-ID resume,
 * and atomic snapshot fallback on gaps, stale epochs, or failed reconnects.
 * While the snapshot is stale, consumers treat controls as view-only.
 */
export class StreamController {
  private readonly client: Pick<HomeClient, "getSnapshot" | "openEvents">;
  private readonly onSnapshot: (snapshot: SnapshotResponse) => void;
  private readonly onEvent: (event: SseEvent) => void;
  private readonly onStatus: (status: StreamStatus) => void;
  private readonly scheduler: Scheduler;
  private readonly now: () => number;
  private readonly maxReconnectAttempts: number;
  private readonly reconnectDelayMs: (attempt: number) => number;

  private status: StreamStatus = {
    phase: "idle",
    stale: true,
    epoch: "",
    revision: "0",
    lastEventId: null,
    lastSyncAtMs: null,
    lastError: null,
  };
  private subscription: { close(): void } | null = null;
  private generation = 0;
  private stopped = false;
  private consecutiveGaps = 0;
  private reconnectAttempts = 0;
  private reconnectCancel: (() => void) | null = null;

  constructor(options: StreamControllerOptions) {
    this.client = options.client;
    this.onSnapshot = options.onSnapshot;
    this.onEvent = options.onEvent;
    this.onStatus = options.onStatus;
    this.scheduler = options.scheduler ?? defaultScheduler();
    this.now = options.now ?? (() => Date.now());
    this.maxReconnectAttempts =
      options.maxReconnectAttempts ?? DEFAULT_MAX_RECONNECT_ATTEMPTS;
    this.reconnectDelayMs = options.reconnectDelayMs ?? defaultReconnectDelay;
  }

  start(): void {
    this.stopped = false;
    this.reconnectAttempts = 0;
    this.requestResync(true);
  }

  stop(): void {
    this.stopped = true;
    this.clearReconnectTimer();
    this.closeStream();
    this.update({ phase: "stopped", stale: true });
  }

  statusSnapshot(): StreamStatus {
    return { ...this.status };
  }

  refreshSnapshot(): void {
    this.requestResync();
  }

  private update(patch: Partial<StreamStatus>): void {
    this.status = { ...this.status, ...patch };
    this.onStatus({ ...this.status });
  }

  private clearReconnectTimer(): void {
    if (this.reconnectCancel !== null) {
      const cancel = this.reconnectCancel;
      this.reconnectCancel = null;
      cancel();
    }
  }

  private closeStream(): void {
    this.generation += 1;
    if (this.subscription !== null) {
      const subscription = this.subscription;
      this.subscription = null;
      subscription.close();
    }
  }

  private openStream(needsSnapshot: boolean): void {
    if (this.stopped) {
      return;
    }
    this.closeStream();
    const generation = this.generation;
    // The server has registered this subscription when onOpen fires. Fetch
    // the baseline only then, retaining intervening events in wire order.
    let buffered: SseEvent[] | null = needsSnapshot ? [] : null;
    let firstEvent = true;
    const deliver = (event: SseEvent) => {
      const first = firstEvent;
      firstEvent = false;
      this.handleEvent(event, first);
    };
    const handlers: EventHandlers = {
      onOpen: async () => {
        if (this.stopped || generation !== this.generation) {
          return;
        }
        if (buffered !== null) {
          let snapshot: SnapshotResponse;
          try {
            snapshot = await this.client.getSnapshot();
          } catch (error) {
            if (generation === this.generation) {
              this.update({ lastError: errorMessage(error) });
              this.handleStreamClosed(true);
            }
            return;
          }
          if (generation !== this.generation) return;
          this.update({
            epoch: snapshot.epoch,
            revision: snapshot.revision,
            lastEventId: snapshot.epoch === this.status.epoch ? this.status.lastEventId : null,
            lastSyncAtMs: this.now(),
          });
          this.onSnapshot(snapshot);
          const events = buffered;
          buffered = null;
          for (const event of events) {
            if (generation !== this.generation) return;
            deliver(event);
          }
          if (generation !== this.generation) return;
        }
        this.reconnectAttempts = 0;
        this.update({ phase: "live", stale: false, lastError: null });
      },
      onEvent: (event) => {
        if (this.stopped || generation !== this.generation) {
          return;
        }
        if (buffered === null) {
          deliver(event);
        } else if (buffered.length < MAX_BUFFERED_EVENTS) {
          buffered.push(event);
        } else {
          this.update({ lastEventId: null, lastError: "Snapshot event buffer exhausted" });
          this.handleStreamClosed(true);
        }
      },
      onError: (error) => {
        if (this.stopped || generation !== this.generation) {
          return;
        }
        this.update({ lastError: errorMessage(error) });
      },
      onClose: () => {
        if (this.stopped || generation !== this.generation) {
          return;
        }
        this.handleStreamClosed(buffered !== null);
      },
    };
    this.subscription = this.client.openEvents(handlers, {
      lastEventId: this.status.lastEventId,
    });
  }

  private handleStreamClosed(needsSnapshot: boolean): void {
    this.closeStream();
    this.update({ phase: "stale", stale: true });
    this.reconnectAttempts += 1;
    if (!needsSnapshot && this.reconnectAttempts > this.maxReconnectAttempts) {
      this.reconnectAttempts = 0;
      this.requestResync();
      return;
    }
    this.scheduleReconnect(Math.min(this.reconnectAttempts, 5), () => {
      this.openStream(needsSnapshot || this.status.lastEventId === null);
    });
  }

  private scheduleReconnect(attempt: number, handler: () => void): void {
    this.clearReconnectTimer();
    const delay = this.reconnectDelayMs(attempt);
    this.reconnectCancel = this.scheduler.setTimeout(() => {
      this.reconnectCancel = null;
      if (!this.stopped) {
        handler();
      }
    }, delay);
  }

  private handleEvent(event: SseEvent, first: boolean): void {
    const epochChanged = event.epoch !== this.status.epoch;
    if ((epochChanged && event.type !== "resync") || !/^evt-[1-9][0-9]{0,18}$/.test(event.event_id)) {
      this.requestResync(epochChanged);
      return;
    }
    const incoming = BigInt(event.event_id.slice(4));
    if (incoming > MAX_I64) {
      this.requestResync(epochChanged);
      return;
    }
    const lastId = this.status.lastEventId;
    const last = lastId !== null && !epochChanged ? BigInt(lastId.slice(4)) : null;
    if (last !== null && incoming <= last) {
      return;
    }
    if (event.type === "resync") {
      // Outside the replay ring, Space can jump to its high-water ID.
      // Consume it before reopening so the marker isn't replayed forever.
      this.consecutiveGaps = 0;
      this.update({
        phase: "stale", stale: true, epoch: event.epoch,
        revision: event.revision, lastEventId: event.event_id,
      });
      this.requestResync();
      return;
    }
    // Only the first full-state delta on a resumed stream may bridge a
    // data gap. Give replay one chance before dropping a stale cursor.
    if (last !== null && incoming !== last + 1n && !(first && event.type === "delta")) {
      this.consecutiveGaps += 1;
      this.requestResync(this.consecutiveGaps > 1);
      return;
    }
    this.consecutiveGaps = 0;
    this.update({
      epoch: event.epoch,
      revision: event.revision,
      lastEventId: event.event_id,
      lastError: null,
    });
    this.onEvent(event);
  }

  private requestResync(resetCursor = false): void {
    if (this.stopped) {
      return;
    }
    if (resetCursor) this.consecutiveGaps = 0;
    this.clearReconnectTimer();
    this.update({
      phase: this.status.epoch === "" ? "connecting" : "stale",
      stale: true,
      lastEventId: resetCursor ? null : this.status.lastEventId,
      lastError: null,
    });
    this.openStream(true);
  }
}
