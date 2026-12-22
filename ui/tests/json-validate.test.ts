import { describe, expect, test } from "bun:test";
import { parseStrictJson, ProtocolError } from "../src/lib/json";
import {
  validateCommandRequest,
  validateDiscoveryResponse,
  validateIgnoreRequest,
  validateInstancePatchRequest,
  validateLocatorConfirmRequest,
  validateLocatorConfirmResponse,
  validateRule,
  validateRuleDeleteRequest,
  validateRulePutRequest,
  validateRulesResponse,
  validateSetupRequest,
  validateSetupStep,
  validateSetupStepRequest,
} from "../src/lib/validate";
import {
  listProtocolJson,
  readProtocolStrictJson,
  readProtocolText,
} from "./helpers";

const BASE_COMMAND = {
  v: 1,
  command_id: "cmd-1",
  target: "lamp-1/main/power",
  value: true,
  expected_epoch: "boot-1",
  expected_revision: "34",
};

describe("strict JSON parser", () => {
  test("parses valid protocol JSON and preserves values", () => {
    const parsed = parseStrictJson(
      '{"a":1,"b":[true,false,null,"text",[1,2,3]],"c":{"d":-5}}',
    );
    expect(parsed).toEqual({
      a: 1,
      b: [true, false, null, "text", [1, 2, 3]],
      c: { d: -5 },
    });
  });

  test("rejects duplicate object keys including escaped equivalents", () => {
    expect(() => parseStrictJson('{"a":1,"a":2}')).toThrow(ProtocolError);
    expect(() => parseStrictJson('{"a":1,"\\u0061":2}')).toThrow(
      /duplicate object key/,
    );
  });

  test("rejects fractional and unsafe JSON numbers", () => {
    expect(() => parseStrictJson('{"value":21.5}')).toThrow(
      /fractional JSON numbers/,
    );
    expect(() => parseStrictJson('{"value":1e1000}')).toThrow();
    expect(() => parseStrictJson('{"value":9007199254740993}')).toThrow(
      /safe JSON interoperability/,
    );
  });

  test("rejects trailing content and excessive nesting", () => {
    expect(() => parseStrictJson("{} trailing")).toThrow(/trailing/);
    let nested = "0";
    for (let index = 0; index < 70; index += 1) {
      nested = `[${nested}]`;
    }
    expect(() => parseStrictJson(nested)).toThrow(/nesting depth/);
  });

  test("ignores __proto__ own properties safely", () => {
    const parsed = parseStrictJson('{"__proto__":{"polluted":true}}');
    expect(Object.prototype.hasOwnProperty.call(parsed, "__proto__")).toBe(true);
    expect(({} as { polluted?: boolean }).polluted).toBeUndefined();
  });
});

describe("protocol v1 semantic validation", () => {
  test("accepts a canonical command and rejects bad revisions", () => {
    expect(validateCommandRequest(BASE_COMMAND).expected_revision).toBe("34");
    expect(
      validateCommandRequest({
        ...BASE_COMMAND,
        expected_revision: "9223372036854775807",
      }).expected_revision,
    ).toBe("9223372036854775807");
    expect(() =>
      validateCommandRequest({
        ...BASE_COMMAND,
        expected_revision: "9223372036854775808",
      }),
    ).toThrow(/exceeds signed 64-bit/);
    expect(() =>
      validateCommandRequest({
        ...BASE_COMMAND,
        expected_revision: "034",
      }),
    ).toThrow(/canonical decimal/);
    expect(() =>
      validateCommandRequest({ ...BASE_COMMAND, expected_revision: 34 }),
    ).toThrow(/expected string/);
    expect(() =>
      validateCommandRequest({ ...BASE_COMMAND, value: 21.5 }),
    ).toThrow(/expected integer/);
    expect(() =>
      validateCommandRequest({ ...BASE_COMMAND, extra: true }),
    ).toThrow(/unknown field/);
    expect(() =>
      validateCommandRequest({ ...BASE_COMMAND, v: 2 }),
    ).toThrow(/unsupported protocol version/);
  });

  test("requires exactly one canonical revision per stored rule", () => {
    const rules = [{
      v: 1, id: "evening", when: { cap: "motion", becomes: true },
      then: [{ cap: "lamp", set: true }],
    }];
    const revisions = { evening: "9223372036854775807" };
    expect(validateRulesResponse({ rules, revisions }).revisions).toEqual(revisions);
    expect(() => validateRulesResponse({ rules })).toThrow(/revisions/);
    for (const invalid of [{}, { evening: 1 }, { evening: "02" }, { ...revisions, extra: "1" }]) {
      expect(() => validateRulesResponse({ rules, revisions: invalid })).toThrow(ProtocolError);
    }
  });

  test("requires the ignored list and validates suppressed candidates too", () => {
    expect(() => validateDiscoveryResponse({ candidates: [] })).toThrow(/ignored/);
    expect(() => validateDiscoveryResponse({ candidates: [], ignored: [{}] })).toThrow(ProtocolError);
  });

  test("validates every pending locator and keeps it optional on older discovery responses", async () => {
    const discovery = await readProtocolStrictJson("api/valid/discovery-response.json") as {
      pending_locators: Record<string, unknown>[];
    };
    const locator = discovery.pending_locators[0]!;
    const lists = { candidates: [], ignored: [] };
    expect(validateDiscoveryResponse(lists)).toEqual(lists);
    for (const invalid of [
      { key: "aa1" }, { key: "AA" }, { key: "aa".repeat(513) }, { instance_id: "bad" },
      { integration: "not-an-id" }, { identity: "" }, { interface: "" }, { address: "" },
      { port: 65536 }, { service_type: "" }, { expires_mono_ms: -1 }, { extra: 1 },
    ]) {
      expect(() => validateDiscoveryResponse({
        ...lists, pending_locators: [locator, { ...locator, ...invalid }],
      })).toThrow(ProtocolError);
    }
  });

  test("BLE driver selection is explicit and paired with unique integration choices", () => {
    const candidate = {
      id: "ble-1", transport: "ble" as const, service_type: "battery", addresses: [],
      instance_name: "Sensor", expires_mono_ms: 10, integration: "battery",
      integrations: ["battery", "sensor"], driver_selection_required: true as const,
    };
    const lists = { candidates: [candidate], ignored: [] };
    expect(validateDiscoveryResponse(lists)).toEqual(lists);
    for (const invalid of [
      { transport: "mdns" }, { driver_selection_required: false },
      { integrations: ["battery", "battery"] }, { integrations: ["sensor", "battery"] },
      { integrations: ["battery"] }, { integrations: ["battery", "not-an-id"] },
    ]) {
      expect(() => validateDiscoveryResponse({
        ...lists, candidates: [{ ...candidate, ...invalid }],
      })).toThrow(ProtocolError);
    }
  });

  test("rejects label-only, ambiguous or malformed setup enum options", () => {
    const option = { value: "local_lan", label: "Local LAN" };
    for (const options of [
      [option.label], [], [option, { ...option, label: "Duplicate" }],
      [{ ...option, label: "" }], [{ ...option, value: "" }], [{ ...option, extra: true }],
    ]) {
      expect(() => validateSetupStep({
        type: "typed_form",
        step_token: "step-1",
        fields: [{ name: "protocol", kind: "enum", options }],
      })).toThrow(ProtocolError);
    }
  });

  test("rejects every documented api invalid fixture", async () => {
    const expectations: Record<
      string,
      (text: string) => void
    > = {
      "duplicate-json-keys.json": (text) => parseStrictJson(text),
      "ignore-wrong-type.json": (text) => validateIgnoreRequest(parseStrictJson(text)),
      "i64-overflow.json": (text) =>
        validateCommandRequest(parseStrictJson(text)),
      "locator-confirm-bad-port.json": (text) => validateLocatorConfirmRequest(parseStrictJson(text)),
      "locator-confirm-empty-key.json": (text) => validateLocatorConfirmRequest(parseStrictJson(text)),
      "locator-confirm-control-key.json": (text) => validateLocatorConfirmRequest(parseStrictJson(text)),
      "locator-confirm-response-false.json": (text) => validateLocatorConfirmResponse(parseStrictJson(text)),
      "missing-required-field.json": (text) =>
        validateCommandRequest(parseStrictJson(text)),
      "revision-as-number.json": (text) =>
        validateCommandRequest(parseStrictJson(text)),
      "temperature-not-in-tenths.json": (text) => parseStrictJson(text),
      "unknown-command-field.json": (text) =>
        validateCommandRequest(parseStrictJson(text)),
      "unknown-request-field.json": (text) =>
        validateIgnoreRequest(parseStrictJson(text)),
      "wrong-type.json": (text) =>
        validateCommandRequest(parseStrictJson(text)),
    };
    const endpoints = {
      setup: validateSetupRequest,
      "setup-step": validateSetupStepRequest,
      "instance-patch": validateInstancePatchRequest,
      "locator-confirm": validateLocatorConfirmRequest,
      "rule-put": validateRulePutRequest,
      "rule-delete": validateRuleDeleteRequest,
    };
    for (const [endpoint, validate] of Object.entries(endpoints)) {
      for (const problem of ["unknown-field", "wrong-type"]) {
        expectations[`${endpoint}-${problem}.json`] = (text) => validate(parseStrictJson(text));
      }
    }
    const files = listProtocolJson("api/invalid");
    expect(files).toEqual(Object.keys(expectations).sort());
    for (const file of files) {
      const text = await readProtocolText(`api/invalid/${file}`);
      expect(() => expectations[file]?.(text), file).toThrow(ProtocolError);
    }
  });

  test("accepts every documented rules valid fixture", async () => {
    const files = listProtocolJson("rules/valid");
    expect(files.length).toBeGreaterThan(0);
    for (const file of files) {
      const parsed = await readProtocolStrictJson(`rules/valid/${file}`);
      const validated = validateRule(parsed);
      expect(validated, file).toEqual(parsed as typeof validated);
    }
  });

  test("rejects every documented rules invalid fixture", async () => {
    const parserRejects = new Set([
      "duplicate-json-keys.json",
      "temperature-not-in-tenths.json",
    ]);
    const files = listProtocolJson("rules/invalid");
    expect(files.length).toBeGreaterThan(0);
    for (const file of files) {
      const text = await readProtocolText(`rules/invalid/${file}`);
      if (parserRejects.has(file)) {
        expect(() => parseStrictJson(text), file).toThrow(ProtocolError);
      } else {
        expect(
          () => validateRule(parseStrictJson(text)),
          file,
        ).toThrow(ProtocolError);
      }
    }
  });

  test("enforces strict rule grammar variants and bounds", () => {
    const baseRule = (overrides: Record<string, unknown> = {}) => ({
      v: 1,
      id: "rule-1",
      when: { cap: "motion-1", becomes: true },
      then: [{ cap: "lamp-1", set: true }],
      ...overrides,
    });
    expect(
      validateRule(
        baseRule({ when: { cap: "motion-1", equals: false } }),
      ).when,
    ).toEqual({ cap: "motion-1", equals: false });
    expect(
      validateRule(
        baseRule({
          when: {
            schedule: {
              time: "23:59",
              days: ["mon", "sun"],
              timezone: "Europe/Paris",
            },
          },
        }),
      ),
    ).toBeDefined();
    expect(
      validateRule(
        baseRule({ if: [{ window: { start: "22:00", end: "06:00" } }] }),
      ),
    ).toBeDefined();
    expect(
      validateRule(
        baseRule({
          then: [
            { scene: "evening" },
            {
              timer: {
                name: "later",
                after_s: 604800,
                then: [{ cap: "lamp-1", set: false }],
              },
            },
          ],
        }),
      ),
    ).toBeDefined();
    expect(
      validateRule(
        baseRule({
          release: {
            when: { cap: "motion-1", becomes: false, for_s: 1 },
            then: [{ scene: "evening" }],
          },
        }),
      ),
    ).toBeDefined();

    const actions64 = Array.from({ length: 64 }, () => ({
      cap: "lamp-1",
      set: true,
    }));
    expect(validateRule(baseRule({ then: actions64 })).then).toHaveLength(64);
    expect(() =>
      validateRule(
        baseRule({ then: [...actions64, { cap: "lamp-1", set: true }] }),
      ),
    ).toThrow(ProtocolError);

    const invalid = [
      baseRule({ when: { schedule: { time: "7:00" } } }),
      baseRule({ when: { schedule: { time: "24:00" } } }),
      baseRule({ when: { schedule: { time: "07:60" } } }),
      baseRule({ when: { schedule: { time: "07:00", days: [] } } }),
      baseRule({
        when: { schedule: { time: "07:00", days: ["mon", "mon"] } },
      }),
      baseRule({
        when: { schedule: { time: "07:00", days: ["funday"] } },
      }),
      baseRule({ when: { schedule: { time: "07:00", timezone: "UTC" } } }),
      baseRule({ when: { cap: "motion-1", becomes: true, equals: true } }),
      baseRule({ when: { cap: "motion-1", equals: true, for_s: 0 } }),
      baseRule({ when: { cap: "motion-1", equals: true, for_s: 604801 } }),
      baseRule({ when: { cap: "bad id", becomes: true } }),
      baseRule({ then: [] }),
      baseRule({ if: [] }),
      baseRule({
        if: [{ window: { start: "08:00", end: "08:00" } }],
      }),
      baseRule({
        if: [{ window: { start: "08:00", end: "09:00", extra: true } }],
      }),
      baseRule({ then: [{ scene: "evening", cap: "lamp-1" }] }),
      baseRule({ then: [{ cap: "lamp-1", set: "x".repeat(65) }] }),
      baseRule({
        then: [
          {
            timer: {
              name: "t",
              after_s: 0,
              then: [{ cap: "lamp-1", set: false }],
            },
          },
        ],
      }),
      baseRule({
        then: [
          {
            timer: {
              name: "t",
              after_s: 604801,
              then: [{ cap: "lamp-1", set: false }],
            },
          },
        ],
      }),
      baseRule({
        then: [
          {
            timer: {
              name: "t",
              after_s: 1,
              then: [
                {
                  timer: {
                    name: "u",
                    after_s: 1,
                    then: [{ cap: "lamp-1", set: false }],
                  },
                },
              ],
            },
          },
        ],
      }),
      baseRule({
        release: {
          when: { schedule: { time: "07:00" } },
          then: [{ cap: "lamp-1", set: false }],
        },
      }),
      baseRule({
        release: {
          when: { cap: "motion-1", equals: false },
          then: [
            {
              timer: {
                name: "t",
                after_s: 1,
                then: [{ cap: "lamp-1", set: false }],
              },
            },
          ],
        },
      }),
      baseRule({ unknown: true }),
    ];
    for (const [index, rule] of invalid.entries()) {
      expect(() => validateRule(rule), `case ${index}`).toThrow(ProtocolError);
    }
  });

  test("rejects duplicate-key fixtures in all protocol surfaces", async () => {
    for (const relative of [
      "ipc/invalid/duplicate-json-keys.json",
      "replication/invalid/duplicate-json-keys.json",
      "rules/invalid/duplicate-json-keys.json",
      "api/invalid/duplicate-json-keys.json",
    ]) {
      const text = await readProtocolText(relative);
      expect(() => parseStrictJson(text), relative).toThrow(/duplicate/);
    }
  });

  test("validates the shared rules fixture", async () => {
    const rule = validateRule(await readProtocolStrictJson("rules/valid/hall-evening.json"));
    expect(rule.id).toBe("hall-evening");
    expect(rule.release?.when).toEqual({
      cap: "motion-1",
      equals: false,
      for_s: 120,
    });
  });
});
