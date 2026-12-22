/**
 * Strict JSON parser for protocol v1.
 *
 * The wire contract forbids duplicate object keys and every numeric field in
 * protocol v1 is an integer. Standard `JSON.parse` silently keeps the last
 * duplicate key and rounds unsafe integers, so protocol input goes through
 * this parser instead.
 */

export class ProtocolError extends Error {
  readonly path: string;

  constructor(message: string, path = "$") {
    super(`${path}: ${message}`);
    this.name = "ProtocolError";
    this.path = path;
  }
}

const MAX_DEPTH = 64;

class StrictJsonParser {
  private readonly text: string;
  private index = 0;

  constructor(text: string) {
    this.text = text;
  }

  parse(): unknown {
    this.skipWhitespace();
    const value = this.parseValue(0, "$");
    this.skipWhitespace();
    if (this.index !== this.text.length) {
      throw new ProtocolError("trailing characters after JSON value");
    }
    return value;
  }

  private skipWhitespace(): void {
    while (this.index < this.text.length) {
      const ch = this.text.charCodeAt(this.index);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        this.index += 1;
      } else {
        break;
      }
    }
  }

  private parseValue(depth: number, path: string): unknown {
    if (depth > MAX_DEPTH) {
      throw new ProtocolError("nesting depth limit exceeded", path);
    }
    if (this.index >= this.text.length) {
      throw new ProtocolError("unexpected end of JSON input", path);
    }
    const ch = this.text[this.index];
    switch (ch) {
      case "{":
        return this.parseObject(depth, path);
      case "[":
        return this.parseArray(depth, path);
      case '"':
        return this.parseString();
      case "t":
        return this.parseLiteral("true", true, path);
      case "f":
        return this.parseLiteral("false", false, path);
      case "n":
        return this.parseLiteral("null", null, path);
      default:
        if (ch === "-" || (ch !== undefined && ch >= "0" && ch <= "9")) {
          return this.parseNumber(path);
        }
        throw new ProtocolError("unexpected token", path);
    }
  }

  private parseLiteral(word: string, value: unknown, path: string): unknown {
    if (this.text.slice(this.index, this.index + word.length) !== word) {
      throw new ProtocolError("invalid literal", path);
    }
    this.index += word.length;
    return value;
  }

  private parseObject(depth: number, path: string): Record<string, unknown> {
    this.index += 1; // {
    const result: Record<string, unknown> = {};
    const keys = new Set<string>();
    this.skipWhitespace();
    if (this.text[this.index] === "}") {
      this.index += 1;
      return result;
    }
    for (;;) {
      this.skipWhitespace();
      if (this.text[this.index] !== '"') {
        throw new ProtocolError("expected object key string", path);
      }
      const key = this.parseString();
      if (keys.has(key)) {
        throw new ProtocolError(`duplicate object key '${key}'`, path);
      }
      keys.add(key);
      this.skipWhitespace();
      if (this.text[this.index] !== ":") {
        throw new ProtocolError("expected ':' after object key", `${path}.${key}`);
      }
      this.index += 1;
      this.skipWhitespace();
      const value = this.parseValue(depth + 1, `${path}.${key}`);
      // defineProperty keeps an own "__proto__" key inert.
      Object.defineProperty(result, key, {
        value,
        enumerable: true,
        writable: true,
        configurable: true,
      });
      this.skipWhitespace();
      const next = this.text[this.index];
      if (next === ",") {
        this.index += 1;
        continue;
      }
      if (next === "}") {
        this.index += 1;
        return result;
      }
      throw new ProtocolError("expected ',' or '}' in object", path);
    }
  }

  private parseArray(depth: number, path: string): unknown[] {
    this.index += 1; // [
    const result: unknown[] = [];
    this.skipWhitespace();
    if (this.text[this.index] === "]") {
      this.index += 1;
      return result;
    }
    for (;;) {
      this.skipWhitespace();
      result.push(this.parseValue(depth + 1, `${path}[${result.length}]`));
      this.skipWhitespace();
      const next = this.text[this.index];
      if (next === ",") {
        this.index += 1;
        continue;
      }
      if (next === "]") {
        this.index += 1;
        return result;
      }
      throw new ProtocolError("expected ',' or ']' in array", path);
    }
  }

  private parseString(): string {
    const start = this.index;
    this.index += 1; // opening quote
    while (this.index < this.text.length) {
      const ch = this.text[this.index];
      if (ch === '"') {
        this.index += 1;
        const raw = this.text.slice(start, this.index);
        try {
          return JSON.parse(raw) as string;
        } catch {
          throw new ProtocolError("malformed string escape");
        }
      }
      if (ch === "\\") {
        this.index += 2;
        continue;
      }
      const code = this.text.charCodeAt(this.index);
      if (code < 0x20) {
        throw new ProtocolError("unescaped control character in string");
      }
      this.index += 1;
    }
    throw new ProtocolError("unterminated string");
  }

  private parseNumber(path: string): number {
    const start = this.index;
    const match = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(
      this.text.slice(this.index),
    );
    if (!match) {
      throw new ProtocolError("malformed number", path);
    }
    const token = match[0];
    this.index += token.length;
    const next = this.text[this.index];
    if (next !== undefined && /[0-9.eE+-]/.test(next)) {
      throw new ProtocolError("malformed number", path);
    }
    const value = Number(token);
    if (!Number.isFinite(value)) {
      throw new ProtocolError("non-finite number", path);
    }
    if (!Number.isInteger(value)) {
      throw new ProtocolError("fractional JSON numbers are not valid in protocol v1", path);
    }
    if (!Number.isSafeInteger(value)) {
      throw new ProtocolError("integer exceeds safe JSON interoperability range", path);
    }
    return value;
  }
}

export function parseStrictJson(text: string): unknown {
  return new StrictJsonParser(text).parse();
}
