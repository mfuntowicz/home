import { ApiError, type HomeClient } from "./api";
import type {
  ApiValue,
  CommandRequest,
  CommandResultEvent,
  CommandStatus,
} from "./types";
import { validateCommandRequest } from "./validate";

export type LocalCommandStatus = "submitting" | CommandStatus;

export interface PendingCommand {
  commandId: string;
  target: string;
  value: ApiValue;
  status: LocalCommandStatus;
  message: string | null;
  uncertain: boolean;
  createdAtMs: number;
}

export interface CommandIndicator {
  label: string;
  tone: "pending" | "uncertain" | "success" | "error";
  terminal: boolean;
  blocksTarget: boolean;
  requiresStatusCheck: boolean;
}

export function indicatorForCommand(
  command: PendingCommand | undefined,
): CommandIndicator | null {
  if (command === undefined) {
    return null;
  }
  switch (command.status) {
    case "submitting":
      return {
        label: "Sending command…",
        tone: "pending",
        terminal: false,
        blocksTarget: true,
        requiresStatusCheck: false,
      };
    case "accepted":
      return {
        label: "Accepted by board — awaiting device confirmation",
        tone: "pending",
        terminal: false,
        blocksTarget: true,
        requiresStatusCheck: false,
      };
    case "submitted":
      return {
        label: "Submitted — awaiting device confirmation",
        tone: "pending",
        terminal: false,
        blocksTarget: true,
        requiresStatusCheck: false,
      };
    case "unknown":
      return {
        label: "Delivery uncertain — check status before retrying",
        tone: "uncertain",
        terminal: false,
        blocksTarget: true,
        requiresStatusCheck: true,
      };
    case "assumed":
      return {
        label: "Assumed — device did not confirm the change",
        tone: "uncertain",
        terminal: true,
        blocksTarget: false,
        requiresStatusCheck: false,
      };
    case "confirmed":
      return {
        label: "Confirmed by device",
        tone: "success",
        terminal: true,
        blocksTarget: false,
        requiresStatusCheck: false,
      };
    case "failed":
      return {
        label: "Failed",
        tone: "error",
        terminal: true,
        blocksTarget: false,
        requiresStatusCheck: false,
      };
    case "rejected":
      return {
        label: "Rejected",
        tone: "error",
        terminal: true,
        blocksTarget: false,
        requiresStatusCheck: false,
      };
    case "expired":
      return {
        label: "Expired",
        tone: "error",
        terminal: true,
        blocksTarget: false,
        requiresStatusCheck: false,
      };
    case "conflict":
      return {
        label: "Conflict — state changed before the command ran",
        tone: "error",
        terminal: true,
        blocksTarget: false,
        requiresStatusCheck: false,
      };
  }
}

const MAX_RETAINED_COMMANDS = 200;

function uuid(): string {
  if (
    typeof crypto !== "undefined" &&
    typeof crypto.randomUUID === "function"
  ) {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

export function buildCommandRequest(
  target: string,
  value: ApiValue,
  epoch: string,
  revision: string,
  commandId: string = uuid(),
): CommandRequest {
  return validateCommandRequest({
    v: 1,
    command_id: commandId,
    target,
    value,
    expected_epoch: epoch,
    expected_revision: revision,
  });
}

export interface CommandCoordinatorOptions {
  commands?: Map<string, PendingCommand>;
  now?: () => number;
  onChange?: (command: PendingCommand) => void;
}

function statusFromApiError(error: ApiError): CommandStatus {
  switch (error.status) {
    case 409:
      return "conflict";
    case 400:
    case 401:
    case 403:
    case 422:
      return "rejected";
    default:
      return "failed";
  }
}

export class CommandCoordinator {
  readonly commands: Map<string, PendingCommand>;
  private readonly client: HomeClient;
  private readonly now: () => number;
  private readonly onChange: ((command: PendingCommand) => void) | undefined;

  constructor(client: HomeClient, options: CommandCoordinatorOptions = {}) {
    this.client = client;
    this.commands = options.commands ?? new Map<string, PendingCommand>();
    this.now = options.now ?? (() => Date.now());
    this.onChange = options.onChange;
  }

  private save(command: PendingCommand): PendingCommand {
    this.commands.set(command.commandId, command);
    this.prune();
    this.onChange?.(command);
    return command;
  }

  private prune(): void {
    if (this.commands.size <= MAX_RETAINED_COMMANDS) {
      return;
    }
    for (const [key, command] of this.commands) {
      if (this.commands.size <= MAX_RETAINED_COMMANDS) {
        break;
      }
      const indicator = indicatorForCommand(command);
      if (indicator?.terminal) {
        this.commands.delete(key);
      }
    }
  }

  async submit(requestBody: CommandRequest): Promise<PendingCommand> {
    const request = validateCommandRequest(requestBody);
    const initial: PendingCommand = {
      commandId: request.command_id,
      target: request.target,
      value: request.value,
      status: "submitting",
      message: null,
      uncertain: false,
      createdAtMs: this.now(),
    };
    this.save(initial);
    try {
      const response = await this.client.postCommand(request);
      return this.save({
        ...initial,
        status: response.status,
        uncertain: response.status === "unknown",
        message:
          response.status === "unknown"
            ? "Delivery uncertain; check status before retrying."
            : null,
      });
    } catch (error) {
      if (error instanceof ApiError) {
        return this.save({
          ...initial,
          status: statusFromApiError(error),
          message: error.message,
        });
      }
      // The acknowledgement may have been lost after durable acceptance.
      // Query the existing command ID before presenting any new action.
      try {
        const existing = await this.client.getCommand(request.command_id);
        return this.save({
          ...initial,
          status: existing.status,
          uncertain: existing.status === "unknown",
          message:
            existing.status === "unknown"
              ? "Delivery uncertain; check status before retrying."
              : null,
        });
      } catch {
        return this.save({
          ...initial,
          status: "unknown",
          uncertain: true,
          message:
            "Acknowledgement lost; delivery is uncertain. Check status before retrying.",
        });
      }
    }
  }

  async refresh(commandId: string): Promise<PendingCommand | undefined> {
    const current = this.commands.get(commandId);
    if (current === undefined) {
      return undefined;
    }
    try {
      const response = await this.client.getCommand(commandId);
      return this.save({
        ...current,
        status: response.status,
        uncertain: response.status === "unknown",
        message:
          response.status === "unknown"
            ? "Delivery uncertain; check status before retrying."
            : null,
      });
    } catch (error) {
      const message =
        error instanceof Error
          ? `Status check failed: ${error.message}`
          : "Status check failed.";
      return this.save({ ...current, message });
    }
  }

  applyCommandResult(event: CommandResultEvent): PendingCommand | undefined {
    const current = this.commands.get(event.command_id);
    if (current === undefined) {
      return undefined;
    }
    return this.save({
      ...current,
      status: event.status,
      uncertain: event.status === "unknown",
      message:
        event.status === "unknown"
          ? "Delivery uncertain; check status before retrying."
          : null,
    });
  }

  indicatorForTarget(target: string): CommandIndicator | null {
    return indicatorForCommand(this.latestForTarget(target));
  }

  latestForTarget(target: string): PendingCommand | undefined {
    let latest: PendingCommand | undefined;
    for (const command of this.commands.values()) {
      if (command.target === target) {
        latest = command;
      }
    }
    return latest;
  }

  blockingForTarget(target: string): PendingCommand | undefined {
    for (const command of this.commands.values()) {
      if (command.target === target && indicatorForCommand(command)?.blocksTarget) {
        return command;
      }
    }
    return undefined;
  }
}
