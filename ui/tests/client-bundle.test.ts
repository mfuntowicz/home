import { expect, test } from "bun:test";
import { build } from "vite";

// Inspect every emitted chunk, not just the entry: a dormant dynamic import
// must not ship the simulation or protocol data in the live build either.
async function clientModules(fixture: boolean): Promise<string[]> {
  const result = await build({
    configFile: false,
    envFile: false,
    logLevel: "silent",
    define: {
      "import.meta.env.VITE_HOME_CLIENT": fixture ? '"fixture"' : "undefined",
    },
    build: {
      write: false,
      minify: false,
      rollupOptions: {
        input: `${import.meta.dir}/../src/lib/client.ts`,
        preserveEntrySignatures: "strict",
      },
    },
  });
  if (!("output" in result)) throw new Error("Expected a single client build");
  return result.output.flatMap((file) =>
    file.type === "chunk" ? Object.keys(file.modules) : [],
  );
}

test("Vite includes simulation code and protocol data only in the fixture build", async () => {
  for (const fixture of [false, true]) {
    const modules = await clientModules(fixture);
    expect(modules.some((id) => id.endsWith("/fixtureClient.ts"))).toBe(fixture);
    expect(modules.some((id) => id.endsWith("/fixtures.ts"))).toBe(fixture);
    expect(modules.some((id) => id.includes("/protocol/v1/"))).toBe(fixture);
  }
});
