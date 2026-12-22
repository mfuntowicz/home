import { describe, expect, test } from "bun:test";
import { SseParser } from "../src/lib/sse";

describe("SSE parser", () => {
  test("parses chunked CRLF frames with ids, events, and multiline data", () => {
    const parser = new SseParser();
    const messages = [
      ...parser.feed(": keepalive\r\nid: evt-1\r\nevent: delta\r\n"),
      ...parser.feed('data: {"a":1}\r'),
      ...parser.feed("\n\r"),
      ...parser.feed("\n"),
      ...parser.feed("data: line one\ndata: line two\n\n"),
    ];
    expect(messages).toEqual([
      { id: "evt-1", event: "delta", data: '{"a":1}' },
      { id: null, event: null, data: "line one\nline two" },
    ]);
  });

  test("ignores comments and resets ids between frames", () => {
    const parser = new SseParser();
    expect(parser.feed(": comment\n\n")).toEqual([]);
    expect(parser.feed("id: evt-1\ndata: one\n\nid: evt-2\ndata: two\n\n")).toEqual([
      { id: "evt-1", event: null, data: "one" },
      { id: "evt-2", event: null, data: "two" },
    ]);
  });

  test("flushes a trailing frame on end", () => {
    const parser = new SseParser();
    expect(parser.feed("id: evt-tail\ndata: tail")).toEqual([]);
    expect(parser.end()).toEqual([
      { id: "evt-tail", event: null, data: "tail" },
    ]);
  });
});
