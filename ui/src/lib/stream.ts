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
  private resyncing = false;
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
    this.update({
      phase: "connecting",
      stale: true,
      lastError: null,
    });
    void this.requestResync();
  }

  stop(): void {
    this.stopped = true;
    this.resyncing = false;
    this.clearReconnectTimer();
    this.closeStream();
    this.update({ phase: "stopped", stale: true });
  }

  statusSnapshot(): StreamStatus {
    return { ...this.status };
  }

  refreshSnapshot(): void {
    void this.requestResync();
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

  private openStream(): void {
    if (this.stopped) {
      return;
    }
    this.closeStream();
    const generation = ++this.generation;
    let firstEvent = true;
    const handlers: EventHandlers = {
      onOpen: () => {
        if (this.stopped || generation !== this.generation) {
          return;
        }
        this.reconnectAttempts = 0;
        this.update({ phase: "live", stale: false, lastError: null });
      },
      onEvent: (event) => {
        if (this.stopped || generation !== this.generation) {
          return;
        }
        const first = firstEvent;
        firstEvent = false;
        this.handleEvent(event, first);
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
        this.handleStreamClosed();
      },
    };
    this.subscription = this.client.openEvents(handlers, {
      lastEventId: this.status.lastEventId,
    });
  }

  private handleStreamClosed(): void {
    this.closeStream();
    this.update({ phase: "stale", stale: true });
    this.reconnectAttempts += 1;
    if (this.reconnectAttempts > this.maxReconnectAttempts) {
      this.reconnectAttempts = 0;
      void this.requestResync();
      return;
    }
    this.scheduleReconnect(this.reconnectAttempts, () => {
      this.openStream();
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
    if (event.epoch !== this.status.epoch || !/^evt-[1-9][0-9]{0,18}$/.test(event.event_id)) {
      void this.requestResync();
      return;
    }
    const incoming = BigInt(event.event_id.slice(4));
    if (incoming > MAX_I64) {
      void this.requestResync();
      return;
    }
    const lastId = this.status.lastEventId;
    if (lastId !== null) {
      const last = BigInt(lastId.slice(4));
      if (incoming <= last) {
        return;
      }
      // Outside the replay ring, the server starts a resumed subscription
      // with a full-state delta at its high-water ID. Only that first delta
      // may bridge a gap. Other gaps must go through a fresh snapshot.
      if (incoming !== last + 1n && !(first && event.type === "delta")) {
        this.consecutiveGaps += 1;
        void this.requestResync();
        return;
      }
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

  private async requestResync(): Promise<void> {
    if (this.stopped || this.resyncing) {
      return;
    }
    this.resyncing = true;
    this.clearReconnectTimer();
    this.closeStream();
    this.update({
      phase: this.status.epoch === "" ? "connecting" : "stale",
      stale: true,
      lastError: null,
    });
    try {
      const snapshot = await this.client.getSnapshot();
      if (this.stopped) {
        return;
      }
      // Give ring replay one chance. A second gap without progress means
      // the old cursor cannot be resumed; start clean from this snapshot.
      const resetCursor = snapshot.epoch !== this.status.epoch || this.consecutiveGaps > 1;
      if (resetCursor) {
        this.consecutiveGaps = 0;
      }
      this.update({
        epoch: snapshot.epoch,
        revision: snapshot.revision,
        lastEventId: resetCursor ? null : this.status.lastEventId,
        lastSyncAtMs: this.now(),
        lastError: null,
      });
      this.onSnapshot(snapshot);
      this.reconnectAttempts = 0;
      this.resyncing = false;
      this.openStream();
    } catch (error) {
      if (this.stopped) {
        return;
      }
      this.resyncing = false;
      this.reconnectAttempts += 1;
      this.update({
        phase: "stale",
        stale: true,
        lastError: errorMessage(error),
      });
      const attempt = Math.min(this.reconnectAttempts, 5);
      this.scheduleReconnect(attempt, () => {
        void this.requestResync();
      });
    }
  }
}
