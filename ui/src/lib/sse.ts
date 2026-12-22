/** Incremental server-sent-events parser for protocol v1 JSON events. */

export interface SseMessage {
  id: string | null;
  event: string | null;
  data: string;
}

export class SseParser {
  private buffer = "";
  private dataLines: string[] = [];
  private eventName: string | null = null;
  private eventId: string | null = null;

  feed(chunk: string): SseMessage[] {
    this.buffer += chunk;
    const messages: SseMessage[] = [];
    for (;;) {
      const boundary = this.findLineBoundary();
      if (boundary === null) {
        break;
      }
      const line = this.buffer.slice(0, boundary.index);
      this.buffer = this.buffer.slice(boundary.index + boundary.length);
      this.processLine(line, messages);
    }
    return messages;
  }

  end(): SseMessage[] {
    const messages: SseMessage[] = [];
    if (this.buffer.length > 0) {
      const line = this.buffer;
      this.buffer = "";
      this.processLine(line, messages);
    }
    this.dispatch(messages);
    return messages;
  }

  private findLineBoundary(): { index: number; length: number } | null {
    for (let i = 0; i < this.buffer.length; i += 1) {
      const ch = this.buffer[i];
      if (ch === "\n") {
        return { index: i, length: 1 };
      }
      if (ch === "\r") {
        if (i + 1 === this.buffer.length) {
          return null; // Wait for a possible following newline in the next chunk.
        }
        return { index: i, length: this.buffer[i + 1] === "\n" ? 2 : 1 };
      }
    }
    return null;
  }

  private processLine(line: string, messages: SseMessage[]): void {
    if (line.length === 0) {
      this.dispatch(messages);
      return;
    }
    if (line.startsWith(":")) {
      return;
    }
    const colon = line.indexOf(":");
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) {
      value = value.slice(1);
    }
    switch (field) {
      case "data":
        this.dataLines.push(value);
        break;
      case "event":
        this.eventName = value;
        break;
      case "id":
        if (!value.includes("\u0000")) {
          this.eventId = value;
        }
        break;
      default:
        break;
    }
  }

  private dispatch(messages: SseMessage[]): void {
    if (this.dataLines.length > 0) {
      messages.push({
        id: this.eventId,
        event: this.eventName,
        data: this.dataLines.join("\n"),
      });
    }
    this.dataLines = [];
    this.eventName = null;
    this.eventId = null;
  }
}
