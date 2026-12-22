import { parseStrictJson } from "../src/lib/json";

export function protocolPath(...parts: string[]): string {
  return `${import.meta.dir}/../../protocol/v1/${parts.join("/")}`;
}

export async function readProtocolText(relativePath: string): Promise<string> {
  return Bun.file(protocolPath(relativePath)).text();
}

export async function readProtocolStrictJson(
  relativePath: string,
): Promise<unknown> {
  return parseStrictJson(await readProtocolText(relativePath));
}

export function listProtocolJson(relativeDir: string): string[] {
  return Array.from(
    new Bun.Glob("*.json").scanSync(protocolPath(relativeDir)),
  ).sort();
}

export async function flushMicrotasks(rounds = 10): Promise<void> {
  for (let index = 0; index < rounds; index += 1) {
    await Promise.resolve();
  }
}
