import { describe, expect, test } from "bun:test";
import { createFixtureClient } from "../src/lib/fixtureClient";
import { ProtocolError } from "../src/lib/json";
import challengeFixture from "../../protocol/v1/ipc/valid/remote-challenge-response.json";
import grantFixture from "../../protocol/v1/replication/valid/authorize-grant.json";
import assertionFixture from "../../protocol/v1/replication/valid/authorize.json";
import commandFixture from "../../protocol/v1/replication/valid/command.json";
import {
  formatRemoteAllowedValues,
  formatRemoteGrantExpiry,
  killSwitchRequest,
  parseRemoteAssertionText,
  parseRemoteNumericRange,
  parseRemoteRgbValues,
  remoteCredentialDisplay,
  remoteGrantDisplay,
  remoteKillSwitchLabel,
  remotePolicyEditable,
  remoteTargetOptions,
  validateRemoteEnrollmentFinish,
  validateRemotePolicyDraft,
} from "../src/lib/remoteAdmin";
import {
  validateRemoteEnrollChallenge,
  validateRemoteEnrollStartRequest,
  validateRemoteGrantResponse,
  validateRemoteOkResponse,
  validateRemotePolicyRequest,
  validateRemoteRevokeRequest,
  validateRemoteStatusResponse,
  validateRemoteWebAuthnAssertion,
} from "../src/lib/validate";
import type { Descriptor } from "../src/lib/types";

const remoteStatusFixture = {
  enabled: true,
  kill_switch: false,
  policy_version: 3,
  connector_connected: true,
  targets: [
    {
      target: "lamp-1/main/power",
      kind: "power" as const,
      allowed_values: [true, false],
    },
    {
      target: "lamp-1/main/brightness",
      kind: "brightness" as const,
      allowed_values: [0, 100],
    },
    {
      target: "daikin-1/main/climate_mode",
      kind: "climate_mode" as const,
      allowed_values: ["heat", "off"],
    },
  ],
  grants: [
    {
      grant_id: "0".repeat(31) + "1",
      target: "lamp-1/main/power",
      expires_mono_ms: 900_000,
    },
  ],
};

function descriptor(
  target: string,
  kind: Descriptor["kind"],
  overrides: Partial<Descriptor> = {},
): Descriptor {
  return {
    target,
    device_id: "device-1",
    kind,
    unit: "",
    access: "read_write",
    ...overrides,
  };
}

describe("remote admin validation", () => {
  test("accepts exact remote status with board per-kind values", () => {
    expect(validateRemoteStatusResponse(structuredClone(remoteStatusFixture))).toEqual(
      remoteStatusFixture,
    );
  });

  test("requires board hex IDs everywhere and a padded standard 32-byte challenge", () => {
    const challenge = validateRemoteEnrollChallenge(challengeFixture.body);
    expect(challenge.challenge_id).toBe(assertionFixture.body.challenge_id);
    const grant = validateRemoteRevokeRequest({ grant_id: grantFixture.body.grant_id });
    expect(commandFixture.body.grant_id).toBe(grant.grant_id);
    expect(commandFixture.body.freshness_token).toBe(grantFixture.body.freshness_token);
    expect(commandFixture.body.freshness_token).toMatch(/^[a-f0-9]{32}$/);
    for (const id of ["grant-1", "a".repeat(31), "a".repeat(33), "F".repeat(32), "g".repeat(32)]) {
      expect(() => validateRemoteEnrollChallenge({ ...challenge, challenge_id: id })).toThrow(/challenge_id/);
      expect(() => validateRemoteGrantResponse({ grant_id: id, expires_mono_ms: 10 })).toThrow(/grant_id/);
      expect(() => validateRemoteRevokeRequest({ grant_id: id })).toThrow(/grant_id/);
      expect(() => validateRemoteStatusResponse({
        ...remoteStatusFixture,
        grants: [{ ...remoteStatusFixture.grants[0]!, grant_id: id }],
      })).toThrow(/grant_id/);
    }
    for (const value of [
      "AQI=", "A".repeat(44), "A".repeat(42) + "==", "_".repeat(43) + "=", "A".repeat(42) + "B=",
    ]) {
      expect(() => validateRemoteEnrollChallenge({ ...challenge, challenge_b64: value })).toThrow(/challenge_b64/);
    }
  });

  test("the owner can edit and read the complete board-size grant scope, not a truncated prefix", () => {
    const targets = Array.from({ length: 256 }, (_, i) => ({
      target: `lamp-${i}/main/power`, kind: "power" as const, allowed_values: [true],
    }));
    const options = remoteTargetOptions(targets.map(({ target }) => descriptor(target, "power")));
    const selected = Object.fromEntries(targets.map(({ target }) => [target, [true]]));
    const policy = validateRemotePolicyDraft(true, selected, {}, options);
    expect(policy.targets).toEqual(targets.map(({ target, allowed_values }) => ({ target, allowed_values })));
    expect(validateRemoteStatusResponse({ ...remoteStatusFixture, targets }).targets).toEqual(targets);
    expect(() => validateRemotePolicyRequest({
      enabled: true, targets: [...policy.targets, { target: "extra", allowed_values: [true] }],
    })).toThrow(/too many/);
  });

  test("rejects unknown fields, unsafe targets and malformed status", () => {
    expect(() =>
      validateRemoteStatusResponse({
        ...structuredClone(remoteStatusFixture),
        extra: true,
      }),
    ).toThrow(/unknown field/);
    expect(() =>
      validateRemoteStatusResponse({
        ...structuredClone(remoteStatusFixture),
        kill_switch: "false",
      }),
    ).toThrow(/expected boolean/);
    expect(() =>
      validateRemoteStatusResponse({
        ...structuredClone(remoteStatusFixture),
        policy_version: "3",
      }),
    ).toThrow(/expected integer/);
    expect(() =>
      validateRemoteStatusResponse({
        ...structuredClone(remoteStatusFixture),
        targets: [
          {
            target: "front-door-lock/main/power",
            kind: "power",
            allowed_values: [true],
          },
        ],
      }),
    ).toThrow(/not allowed/);
    expect(() =>
      validateRemoteStatusResponse({
        ...structuredClone(remoteStatusFixture),
        targets: [
          {
            target: "daikin-1/main/climate_mode",
            kind: "climate_mode",
            allowed_values: ["cool"],
          },
        ],
      }),
    ).toThrow(/heat or off/);
    expect(() =>
      validateRemoteStatusResponse({
        ...structuredClone(remoteStatusFixture),
        targets: [
          {
            target: "lamp-1/main/brightness",
            kind: "brightness",
            allowed_values: [0],
          },
        ],
      }),
    ).toThrow(/exactly \[min, max\]/);
    expect(() =>
      validateRemoteStatusResponse({
        ...structuredClone(remoteStatusFixture),
        targets: [
          {
            target: "lamp-1/main/brightness",
            kind: "brightness",
            allowed_values: [100, 0],
          },
        ],
      }),
    ).toThrow(/min <= max/);
  });

  test("validates remote policy, enrollment and grant shapes strictly", () => {
    expect(
      validateRemotePolicyRequest({
        enabled: true,
        targets: [
          {
            target: "lamp-1/main/power",
            allowed_values: [true],
          },
        ],
      }),
    ).toEqual({
      enabled: true,
      targets: [{ target: "lamp-1/main/power", allowed_values: [true] }],
    });
    expect(() =>
      validateRemotePolicyRequest({
        enabled: true,
        targets: [
          {
            target: "daikin-1/main/climate_mode",
            allowed_values: ["cool"],
          },
        ],
      }),
    ).toThrow(/heat or off/);
    expect(() =>
      validateRemotePolicyRequest({
        enabled: true,
        targets: [],
        extra: true,
      }),
    ).toThrow(/unknown field/);
    expect(
      validateRemoteEnrollStartRequest({
        credential_id: "credential_1",
        origin: "https://home.example",
        rp_id: "home.example",
      }),
    ).toEqual({
      credential_id: "credential_1",
      origin: "https://home.example",
      rp_id: "home.example",
    });
    expect(() =>
      validateRemoteEnrollStartRequest({
        credential_id: "credential_1",
        origin: "http://home.example/path",
        rp_id: "home.example",
      }),
    ).toThrow(/HTTPS origin/);
    expect(
      validateRemoteWebAuthnAssertion({
        id: "credential_1",
        rawId: "credential_1",
        type: "public-key",
        response: {
          clientDataJSON: "client-data",
          authenticatorData: "auth-data",
          signature: "signature",
        },
      }),
    ).toEqual({
      id: "credential_1",
      rawId: "credential_1",
      type: "public-key",
      response: {
        clientDataJSON: "client-data",
        authenticatorData: "auth-data",
        signature: "signature",
      },
    });
    expect(() =>
      validateRemoteWebAuthnAssertion({
        id: "credential_1",
        rawId: "credential_1",
        type: "public-key",
        response: {
          clientDataJSON: "client-data",
          authenticatorData: "auth-data",
          signature: "signature",
          extra: true,
        },
      }),
    ).toThrow(/unknown field/);
    expect(
      validateRemoteGrantResponse({
        grant_id: grantFixture.body.grant_id,
        expires_mono_ms: 10,
      }),
    ).toEqual({ grant_id: grantFixture.body.grant_id, expires_mono_ms: 10 });
    expect(() =>
      validateRemoteGrantResponse({
        grant_id: grantFixture.body.grant_id,
        expires_mono_ms: 10,
        fingerprint: "credential_1",
      }),
    ).toThrow(/unknown field/);
    expect(validateRemoteOkResponse({ ok: true })).toEqual({ ok: true });
  });
});

describe("remote allowlist editor logic", () => {
  test("exposes only writable lights and approved HVAC modes and setpoints", () => {
    const options = remoteTargetOptions([
      descriptor("lamp-1/main/power", "power"),
      descriptor("lamp-1/main/brightness", "brightness", { min: 0, max: 100, step: 5 }),
      descriptor("lamp-1/main/rgb", "rgb"),
      descriptor("daikin-1/main/climate_mode", "climate_mode", {
        enum_values: ["heat", "off", "cool"],
      }),
      descriptor("daikin-1/main/target_temperature", "target_temperature", {
        min: 100,
        max: 300,
        step: 5,
      }),
      descriptor("lamp-1/main/color_temperature", "color_temperature", {
        min: 153,
        max: 500,
      }),
      descriptor("front-door-lock/main/power", "power"),
      descriptor("sensor-1/main/motion", "motion"),
      descriptor("lamp-2/main/power", "power", { access: "read" }),
    ]);

    expect(options.map((option) => option.target)).toEqual([
      "daikin-1/main/climate_mode",
      "daikin-1/main/target_temperature",
      "lamp-1/main/brightness",
      "lamp-1/main/color_temperature",
      "lamp-1/main/power",
      "lamp-1/main/rgb",
    ]);
    expect(options[0]?.input.kind).toBe("climate");
    expect(options[1]?.input).toMatchObject({
      kind: "numeric_range", min: 100, max: 300, step: 5,
      label: expect.stringMatching(/target temperature/i),
    });
    expect(options[2]?.input).toMatchObject({ label: expect.stringMatching(/brightness/i) });
    expect(options[3]?.input).toMatchObject({ label: expect.stringMatching(/color.temperature/i) });
    expect(options[4]?.input.kind).toBe("boolean");
    expect(options[5]?.input.kind).toBe("rgb");
  });

  test("matches opaque targets to device names and bounds existing setpoint grants", () => {
    const target = "a".repeat(32);
    const device_id = "b".repeat(32);
    const options = remoteTargetOptions([
      descriptor(target, "target_temperature", { device_id, min: 160, max: 250, step: 5 }),
    ], [
      { id: target, name: "Not the owner", instance_id: "other", available: true },
      { id: device_id, name: "Bedroom", instance_id: "climate", available: true },
    ]);
    expect(options[0]?.label).toBe(`Bedroom · ${target}`);
    const selected = { [target]: [180, 215] };
    expect(validateRemotePolicyDraft(true, selected, { [target]: "180, 215" }, options)).toEqual({
      enabled: true,
      targets: [{ target, allowed_values: [180, 215] }],
    });
    expect(() => validateRemotePolicyDraft(true, selected, { [target]: "180, 260" }, options))
      .toThrow(/outside/);
    expect(() => validateRemotePolicyDraft(true, selected, { [target]: "180, 211" }, options))
      .toThrow(/step/);
  });

  test("preserves reactive HVAC modes and a single approved setpoint without widening it", () => {
    const options = remoteTargetOptions([
      descriptor("mode", "climate_mode"),
      descriptor("setpoint", "target_temperature", { min: 160, max: 250, step: 5 }),
      descriptor("unbounded", "target_temperature"),
    ]);
    expect(options.map((option) => option.target)).toEqual(["mode", "setpoint"]);
    const status = validateRemoteStatusResponse({
      ...remoteStatusFixture,
      targets: [
        { target: "mode", kind: "climate_mode", allowed_values: ["heat", "off"] },
        { target: "setpoint", kind: "target_temperature", allowed_values: [215, 215] },
      ],
      grants: [],
    });
    // Svelte's deep state proxies the arrays loaded into the editor.
    const selected = {
      mode: new Proxy(status.targets[0]!.allowed_values, {}),
      setpoint: status.targets[1]!.allowed_values,
    };
    const draft = validateRemotePolicyDraft(true, selected, { setpoint: "215, 215" }, options);
    expect(draft.targets).toEqual([
      { target: "mode", allowed_values: ["heat", "off"] },
      { target: "setpoint", allowed_values: [215, 215] },
    ]);
  });

  test("validates draft values and rejects non-Heat/Off HVAC values", () => {
    const options = remoteTargetOptions([
      descriptor("lamp-1/main/power", "power"),
      descriptor("lamp-1/main/brightness", "brightness", { min: 0, max: 100, step: 5 }),
      descriptor("daikin-1/main/climate_mode", "climate_mode", {
        enum_values: ["heat", "off"],
      }),
    ]);

    expect(
      validateRemotePolicyDraft(
        true,
        {
          "lamp-1/main/power": [true],
          "lamp-1/main/brightness": [],
          "daikin-1/main/climate_mode": ["heat", "off"],
        },
        { "lamp-1/main/brightness": "0, 100" },
        options,
      ),
    ).toEqual({
      enabled: true,
      targets: [
        { target: "lamp-1/main/power", allowed_values: [true] },
        { target: "lamp-1/main/brightness", allowed_values: [0, 100] },
        {
          target: "daikin-1/main/climate_mode",
          allowed_values: ["heat", "off"],
        },
      ],
    });

    expect(() =>
      validateRemotePolicyDraft(
        true,
        { "daikin-1/main/climate_mode": ["cool"] },
        {},
        options,
      ),
    ).toThrow(/heat or off/);
    expect(() =>
      validateRemotePolicyDraft(
        true,
        { "lamp-1/main/brightness": [] },
        { "lamp-1/main/brightness": "150" },
        options,
      ),
    ).toThrow(/exactly two/);
    expect(() =>
      validateRemotePolicyDraft(
        true,
        { "lamp-1/main/brightness": [] },
        { "lamp-1/main/brightness": "0, 101" },
        options,
      ),
    ).toThrow(/outside/);
    expect(() =>
      validateRemotePolicyDraft(
        true,
        { "lamp-1/main/brightness": [] },
        { "lamp-1/main/brightness": "100, 0" },
        options,
      ),
    ).toThrow(/must not exceed/);
    expect(() =>
      validateRemotePolicyDraft(
        true,
        { "unknown-1/main/power": [true] },
        {},
        options,
      ),
    ).toThrow(/not currently editable/);
  });

  test("parses bounded numeric ranges and RGB allowlist values", () => {
    expect(parseRemoteNumericRange("0, 100", 0, 100, 5)).toEqual([0, 100]);
    expect(() => parseRemoteNumericRange("0, 51", 0, 100, 5)).toThrow(/step/);
    expect(() => parseRemoteNumericRange("0, 101", 0, 100, 5)).toThrow(/outside/);
    expect(() => parseRemoteNumericRange("100, 0", 0, 100, 5)).toThrow(
      /must not exceed/,
    );
    expect(() => parseRemoteNumericRange("0, 50, 100", 0, 100, 5)).toThrow(
      /exactly two/,
    );
    expect(parseRemoteRgbValues("10, 20, 30")).toEqual([10, 20, 30]);
    expect(() => parseRemoteRgbValues("10, 20, 256")).toThrow(/between 0 and 255/);
  });
});

describe("fixture remote admin flow", () => {
  test("supports policy, enrollment, grant display, revoke and kill switch", async () => {
    const client = createFixtureClient({ emitEvents: false });
    const initial = await client.getRemoteStatus();
    expect(initial).toMatchObject({
      enabled: false,
      kill_switch: false,
      policy_version: 1,
      connector_connected: true,
      targets: [],
      grants: [],
    });

    await client.putRemotePolicy({
      enabled: true,
      targets: [
        { target: "lamp-1/main/power", allowed_values: [true, false] },
        {
          target: "daikin-1/main/climate_mode",
          allowed_values: ["heat", "off"],
        },
        {
          target: "lamp-1/main/brightness",
          allowed_values: [0, 100],
        },
      ],
    });
    const enabled = await client.getRemoteStatus();
    expect(enabled.enabled).toBe(true);
    expect(enabled.policy_version).toBe(2);
    expect(enabled.targets).toEqual([
      {
        target: "lamp-1/main/power",
        kind: "power",
        allowed_values: [true, false],
      },
      {
        target: "daikin-1/main/climate_mode",
        kind: "climate_mode",
        allowed_values: ["heat", "off"],
      },
      {
        target: "lamp-1/main/brightness",
        kind: "brightness",
        allowed_values: [0, 100],
      },
    ]);

    const credential = await remoteCredentialDisplay("credential_1");
    expect(credential).toEqual({
      credentialId: "credential_1",
      fingerprint: "06ee89c405e075b3c7904bc35d4ab5a21d6e71fff624b11b2e1f8777772bed97",
    });
    const challenge = await client.startRemoteEnrollment({
      credential_id: credential.credentialId,
      origin: "https://home.example",
      rp_id: "home.example",
    });
    const challengeId = challenge.challenge_id;
    expect(challengeId).toMatch(/^[0-9a-f]{32}$/);
    expect(challenge).toMatchObject({
      origin: "https://home.example",
      rp_id: "home.example",
      expires_utc_ms: 1_766_352_060_000,
    });
    const grant = await client.finishRemoteEnrollment({
      challenge_id: challengeId,
      credential_id: credential.credentialId,
      response: {
        id: "credential_1",
        rawId: "credential_1",
        type: "public-key",
        response: {
          clientDataJSON: "client-data",
          authenticatorData: "auth-data",
          signature: "signature",
        },
      },
    });
    expect(grant).toEqual({
      grant_id: expect.stringMatching(/^[0-9a-f]{32}$/),
      expires_mono_ms: 900_000,
    });

    const withGrant = await client.getRemoteStatus();
    expect(withGrant.grants).toHaveLength(3);
    expect(withGrant.grants[0]?.grant_id).toBe(grant.grant_id);
    expect(formatRemoteAllowedValues(["heat", "off"])).toBe("heat, off");
    expect(formatRemoteAllowedValues([0, 100], "brightness")).toBe("0–100");
    expect(remoteGrantDisplay(grant, credential)).toEqual({
      grantId: grant.grant_id,
      credentialId: credential.credentialId,
      fingerprint: credential.fingerprint,
      expiryLabel: "expires at board monotonic 900000 ms",
    });
    expect(formatRemoteGrantExpiry(42)).toBe(
      "expires at board monotonic 42 ms",
    );

    await client.revokeRemoteGrant({ grant_id: grant.grant_id });
    expect((await client.getRemoteStatus()).grants).toEqual([]);

    await client.setRemoteKillSwitch(killSwitchRequest(false));
    expect(await client.getRemoteStatus()).toMatchObject({
      kill_switch: true,
      connector_connected: false,
      enabled: false,
    });
    const locked = await client.getRemoteStatus();
    expect(locked.targets).toEqual(enabled.targets);
    expect(remotePolicyEditable(locked, false, false)).toBe(false);
    for (const enabled of [false, true]) {
      await expect(client.putRemotePolicy({ enabled, targets: [] })).rejects.toMatchObject({ status: 403 });
      expect(await client.getRemoteStatus()).toEqual(locked);
    }
    await client.setRemoteKillSwitch({ engage: false });
    expect(await client.getRemoteStatus()).toMatchObject({
      kill_switch: false, enabled: false, targets: enabled.targets, grants: [],
    });
    const released = await client.getRemoteStatus();
    expect(remotePolicyEditable(released, false, false)).toBe(true);
    expect(remotePolicyEditable(released, true, false)).toBe(false);
    expect(remotePolicyEditable(released, false, true)).toBe(false);
    expect(remotePolicyEditable(null, false, false)).toBe(false);
    await client.putRemotePolicy({ enabled: true, targets: [{ target: "lamp", allowed_values: [true] }] });
    expect((await client.getRemoteStatus()).enabled).toBe(true);
    expect(remoteKillSwitchLabel(true)).toBe("Release kill switch");
    expect(killSwitchRequest(true)).toEqual({ engage: false });
    expect(remoteKillSwitchLabel(false)).toBe("Engage kill switch");
  });

  test("rejects disallowed policy values before fixture state changes", async () => {
    const client = createFixtureClient({ emitEvents: false });
    await expect(() =>
      client.putRemotePolicy({
        enabled: true,
        targets: [
          {
            target: "daikin-1/main/climate_mode",
            allowed_values: ["cool"],
          },
        ],
      }),
    ).toThrow(/heat or off/);
    expect(await client.getRemoteStatus()).toEqual({
      enabled: false,
      kill_switch: false,
      policy_version: 1,
      connector_connected: true,
      targets: [],
      grants: [],
    });
  });
});

describe("remote admin display helpers", () => {
  test("parses strict assertion JSON and fails closed on malformed input", () => {
    expect(
      parseRemoteAssertionText(
        JSON.stringify({
          id: "credential_1",
          rawId: "credential_1",
          type: "public-key",
          response: {
            clientDataJSON: "client-data",
            authenticatorData: "auth-data",
            signature: "signature",
          },
        }),
      ),
    ).toEqual({
      id: "credential_1",
      rawId: "credential_1",
      type: "public-key",
      response: {
        clientDataJSON: "client-data",
        authenticatorData: "auth-data",
        signature: "signature",
      },
    });
    expect(() =>
      parseRemoteAssertionText('{"id":"credential_1","id":"other"}'),
    ).toThrow(/duplicate/);
    expect(() => parseRemoteAssertionText("not json")).toThrow(ProtocolError);
  });

  test("a transferred assertion cannot substitute a different credential for the reviewed fingerprint", () => {
    const assertion = {
      id: "credential_1",
      rawId: "credential_1",
      type: "public-key" as const,
      response: { clientDataJSON: "client-data", authenticatorData: "auth-data", signature: "signature" },
    };
    const input = { credential_id: assertion.id, challenge_id: challengeFixture.body.challenge_id, assertion };
    expect(() => validateRemoteEnrollmentFinish({ ...input, challenge_id: "challenge" })).toThrow(/challenge_id/);
    expect(validateRemoteEnrollmentFinish(input)).toEqual({
      challenge_id: input.challenge_id, credential_id: assertion.id, response: assertion,
    });
    for (const change of [{ id: "another" }, { rawId: "another" }]) {
      expect(() => validateRemoteEnrollmentFinish({ ...input, assertion: { ...assertion, ...change } }))
        .toThrow(/reviewed credential/);
    }
  });

  test("returns strict remote status after fixture policy updates", async () => {
    const client = createFixtureClient({ emitEvents: false });
    await client.putRemotePolicy({
      enabled: true,
      targets: [{ target: "lamp-1/main/power", allowed_values: [true] }],
    });
    const status = await client.getRemoteStatus();
    expect(status).toEqual({
      enabled: true,
      kill_switch: false,
      policy_version: 2,
      connector_connected: true,
      targets: [
        {
          target: "lamp-1/main/power",
          kind: "power",
          allowed_values: [true],
        },
      ],
      grants: [],
    });
  });
});

describe("extended machine kinds stay local-only", () => {
  const extendedKinds = [
    "machine_state",
    "remaining_time",
    "machine_action",
    "wrinkle_prevention",
    "sanitize",
    "machine_remote_control",
  ] as const;

  test("remote options exclude every extended kind while preserving lights", () => {
    const options = remoteTargetOptions([
      ...extendedKinds.map((kind) => descriptor(`washer/main/${kind}`, kind)),
      descriptor("lamp-1/main/power", "power"),
    ]);
    expect(options.map((option) => option.target)).toEqual([
      "lamp-1/main/power",
    ]);
    expect(options[0]?.input.kind).toBe("boolean");
  });

  test("remote status and policy drafts reject every extended kind", () => {
    for (const kind of extendedKinds) {
      const target = `washer/main/${kind}`;
      expect(() =>
        validateRemoteStatusResponse({
          enabled: true,
          kill_switch: false,
          policy_version: 1,
          connector_connected: true,
          targets: [{ target, kind, allowed_values: [true] }],
          grants: [],
        }),
      ).toThrow(/kind/);
      expect(() =>
        validateRemotePolicyDraft(true, { [target]: [true] }, {}, []),
      ).toThrow(/not currently editable/);
    }
  });
});