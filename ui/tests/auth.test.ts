import { describe, expect, test } from "bun:test";
import { ApiError } from "../src/lib/api";
import { resolveSession } from "../src/lib/auth";
import { createLiveClient, type FetchLike } from "../src/lib/client";
import { protocolFixtures } from "../src/lib/fixtures";
import { ProtocolError } from "../src/lib/json";
import { parseRemoteAssertionText } from "../src/lib/remoteAdmin";
import {
  getRemoteAssertion,
  parseApprovalRequest,
  formatApprovalRequest,
  type PasskeyStore,
} from "../src/lib/webauthn";

const code = "0123456789abcdef0123456789abcdef";
const signedIn = { authenticated: true, principal: "local-owner", csrf_token: "fresh-token" };
const registration = {
  ceremony_id: "create-id",
  challenge: {
    publicKey: {
      challenge: "-_8",
      user: { id: "AQI", name: "local-owner", displayName: "Local owner" },
      rp: { id: "localhost", name: "Home" },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { userVerification: "required" },
      excludeCredentials: [{ type: "public-key", id: "_w", transports: ["usb"] }],
    },
  },
};
const login = {
  login_id: "login-id",
  challenge: {
    publicKey: {
      challenge: "-_8",
      rpId: "localhost",
      userVerification: "required",
      allowCredentials: [{ type: "public-key", id: "-_4", transports: ["internal"] }],
    },
  },
};
const key = { id: "-_4", rawId: "-_4", type: "public-key" as const };
const bytes = (...values: number[]) => new Uint8Array(values).buffer;
const credential = (response: object) => ({
  ...key, rawId: bytes(251, 254), response: { clientDataJSON: bytes(255), ...response },
} as unknown as PublicKeyCredential);
const assertion = credential({
  authenticatorData: bytes(1, 2), signature: bytes(251, 255), userHandle: bytes(0),
});
const assertionJson = {
  ...key,
  response: { clientDataJSON: "_w", authenticatorData: "AQI", signature: "-_8", userHandle: "AA" },
};

function fakeBrowser() {
  const created: PublicKeyCredentialCreationOptions[] = [];
  const requested: PublicKeyCredentialRequestOptions[] = [];
  const credentials: PasskeyStore = {
    async create(options) {
      created.push(options!.publicKey!);
      return credential({ attestationObject: bytes(0, 1, 2) });
    },
    async get(options) {
      requested.push(options!.publicKey!);
      return assertion;
    },
  };
  return { credentials, created, requested };
}

function transport(responses: Record<string, Response>) {
  const calls: { path: string; method: string; body: unknown; csrf: string | null }[] = [];
  const fetch: FetchLike = async (input, init) => {
    const path = String(input);
    expect(init?.credentials).toBe("same-origin");
    expect(init?.cache).toBe("no-store");
    calls.push({
      path,
      method: init!.method!,
      body: init?.body === undefined ? undefined : JSON.parse(String(init.body)),
      csrf: new Headers(init?.headers).get("x-csrf-token"),
    });
    const reply = responses[path];
    if (!reply) throw new Error(`Unexpected request to ${path}`);
    return reply.clone();
  };
  return { fetch, calls };
}

const unauthorized = () => Response.json(protocolFixtures.errors[401], { status: 401 });

describe("browser session routing", () => {
  test("local 401 selects the enrollment or existing owner screen; Space 401 selects OIDC", async () => {
    for (const enrolled of [false, true]) {
      const { fetch, calls } = transport({
        "/v1/session": unauthorized(),
        "/v1/auth/session": Response.json({ authenticated: false, enrolled }),
      });
      expect(await resolveSession(createLiveClient({ fetch }))).toEqual({ kind: "local", enrolled });
      expect(calls.map((call) => call.path)).toEqual(["/v1/session", "/v1/auth/session"]);
    }
    const { fetch } = transport({
      "/v1/session": unauthorized(),
      "/v1/auth/session": Response.json({
        code: "not_found", request_id: "request", message: "Not found.", retryable: false,
      }, { status: 404 }),
    });
    expect(await resolveSession(createLiveClient({ fetch }))).toEqual({ kind: "space" });
  });

  test("a server error or malformed local auth status never selects the Space login", async () => {
    for (const response of [
      Response.json(protocolFixtures.errors[503], { status: 503 }),
      Response.json({ authenticated: true, enrolled: true, principal: "owner" }),
      Response.json({ ...signedIn, enrolled: true, csrf_token: "bad\ntoken" }),
      Response.json({ authenticated: false, enrolled: true, csrf_token: "stale" }),
    ]) {
      const { fetch } = transport({ "/v1/session": unauthorized(), "/v1/auth/session": response });
      await expect(resolveSession(createLiveClient({ fetch }))).rejects.toThrow();
    }
  });

  test("restored local session uses the status token for revocation and clears it afterwards", async () => {
    const responses = {
      "/v1/session": Response.json(protocolFixtures.session),
      "/v1/auth/session": Response.json({ ...signedIn, enrolled: true }),
      "/v1/auth/revoke-sessions": Response.json({ authenticated: false, revoked: 3 }),
    };
    const { fetch, calls } = transport(responses);
    const client = createLiveClient({ fetch });
    expect(await resolveSession(client)).toEqual({ kind: "ready", session: protocolFixtures.session });
    expect(await client.revokeSessions()).toBe(3);
    expect(calls.at(-1)).toMatchObject({ method: "POST", csrf: "fresh-token" });
    responses["/v1/auth/session"] = Response.json({ authenticated: false, enrolled: true });
    await expect(client.startDiscoveryScan()).rejects.toThrow();
    expect(calls.at(-1)?.path).toBe("/v1/auth/session");
  });

  test("Space logout sends the session header token and accepts an empty 204", async () => {
    const session = { features: ["remote_view"] };
    const { fetch, calls } = transport({
      "/v1/session": Response.json(session, { headers: { "x-csrf-token": "oidc-token" } }),
      "/v1/auth/logout": new Response(null, { status: 204 }),
    });
    const client = createLiveClient({ fetch });
    expect(await resolveSession(client)).toEqual({ kind: "ready", session });
    await client.logout();
    expect(calls.map((call) => call.path)).toEqual(["/v1/session", "/v1/auth/logout"]);
    expect(calls[1]).toMatchObject({ method: "POST", csrf: "oidc-token" });
  });

  test("expired dashboard REST and stream requests notify the session gate, unlike rejected login", async () => {
    const { fetch } = transport({
      "/v1/auth/login/start": unauthorized(),
      "/v1/snapshot": unauthorized(),
      "/v1/events": unauthorized(),
    });
    let expired = 0;
    const client = createLiveClient({ fetch, credentials: fakeBrowser().credentials, onUnauthorized: () => expired++ });
    await expect(client.login()).rejects.toBeInstanceOf(ApiError);
    expect(expired).toBe(0);
    await expect(client.getSnapshot()).rejects.toBeInstanceOf(ApiError);
    expect(expired).toBe(1);
    const closed = Promise.withResolvers<void>();
    client.openEvents({ onEvent() {}, onClose: () => closed.resolve() });
    await closed.promise;
    expect(expired).toBe(2);
  });
});

describe("local browser passkey ceremonies", () => {
  for (const route of ["enroll", "recovery"] as const) {
    test(`${route} consumes a console code, creates a credential and uses the new CSRF token`, async () => {
      const { fetch, calls } = transport({
        [`/v1/auth/${route}/start`]: Response.json(registration),
        [`/v1/auth/${route}/finish`]: Response.json(signedIn),
        "/v1/auth/logout": Response.json({ authenticated: false }),
      });
      const { credentials, created } = fakeBrowser();
      const client = createLiveClient({ fetch, credentials });
      if (route === "enroll") await client.enroll(code);
      else await client.recover(code);
      expect(created).toHaveLength(1);
      expect(created[0]!.challenge).toEqual(new Uint8Array([251, 255]));
      expect(created[0]!.user.id).toEqual(new Uint8Array([1, 2]));
      expect(created[0]!.excludeCredentials![0]).toEqual({
        type: "public-key", id: new Uint8Array([255]), transports: ["usb"],
      });
      expect(created[0]!.authenticatorSelection?.userVerification).toBe("required");
      await client.logout();
      expect(calls[0]).toMatchObject({ method: "POST", body: { code }, csrf: null });
      expect(calls[1]!.body).toEqual({
        ceremony_id: "create-id",
        credential: { ...key, response: { clientDataJSON: "_w", attestationObject: "AAEC" } },
      });
      expect(calls[2]).toMatchObject({ path: "/v1/auth/logout", csrf: "fresh-token" });
    });
  }

  test("login decodes allowCredentials and sends only the assertion and matching login ID", async () => {
    const { credentials, requested } = fakeBrowser();
    const { fetch, calls } = transport({
      "/v1/auth/login/start": Response.json(login),
      "/v1/auth/login/finish": Response.json(signedIn),
      "/v1/discovery/scans": Response.json(protocolFixtures.discoveryScanResponse),
    });
    const client = createLiveClient({ credentials, fetch });
    await client.login();
    expect(requested[0]).toMatchObject({ rpId: "localhost", userVerification: "required" });
    expect(requested[0]!.challenge).toEqual(new Uint8Array([251, 255]));
    expect(requested[0]!.allowCredentials![0]!.id).toEqual(new Uint8Array([251, 254]));
    expect(calls[0]).toMatchObject({ method: "POST", body: {} });
    expect(calls[1]!.body).toEqual({ login_id: "login-id", credential: assertionJson });
    await client.startDiscoveryScan();
    expect(calls[2]?.csrf).toBe("fresh-token");
  });

  test("a denied code, malformed challenge or dismissed browser prompt never finishes", async () => {
    const { credentials, created, requested } = fakeBrowser();
    const { fetch, calls } = transport({
      "/v1/auth/enroll/start": unauthorized(),
      "/v1/auth/recovery/start": Response.json(registration),
      "/v1/auth/login/start": Response.json({
        ...login, challenge: { publicKey: { ...login.challenge.publicKey, challenge: "not base64" } },
      }),
    });
    const client = createLiveClient({ credentials, fetch });
    await expect(client.enroll(code)).rejects.toBeInstanceOf(ApiError);
    await expect(client.login()).rejects.toBeInstanceOf(ProtocolError);
    expect(created).toHaveLength(0);
    expect(requested).toHaveLength(0);
    credentials.create = async () => null;
    await expect(client.recover(code)).rejects.toThrow(/cancelled/);
    expect(calls.map((call) => call.path)).toEqual([
      "/v1/auth/enroll/start", "/v1/auth/login/start", "/v1/auth/recovery/start",
    ]);
  });
});

describe("Space-origin browser approval", () => {
  const challenge = {
    challenge_id: code,
    challenge_b64: "+/8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    origin: "https://home.example",
    rp_id: "home.example",
    expires_utc_ms: 1_766_352_060_000,
  };

  test("carries only the board challenge and the separate credential, requiring user verification", async () => {
    const { credentials, requested } = fakeBrowser();
    const input = formatApprovalRequest({ ...challenge, credentialId: key.id, fingerprint: "local-only" });
    expect(input).not.toContain("local-only");
    const approval = parseApprovalRequest(input);
    const signed = await getRemoteAssertion(approval, challenge.origin, credentials);
    expect(parseRemoteAssertionText(JSON.stringify(signed))).toEqual(assertionJson);
    expect(requested[0]).toMatchObject({ rpId: challenge.rp_id, userVerification: "required", timeout: 60_000 });
    expect(requested[0]!.challenge).toEqual(new Uint8Array([251, 255, ...Array(30).fill(0)]));
    expect(requested[0]!.allowCredentials).toEqual([{ type: "public-key", id: new Uint8Array([251, 254]) }]);
  });

  test("wrong origin, unrelated RP or malformed challenge cannot prompt a passkey", async () => {
    const { credentials, requested } = fakeBrowser();
    const approval = { ...challenge, credentialId: key.id };
    await expect(getRemoteAssertion(approval, "https://localhost", credentials)).rejects.toThrow(/origin/);
    await expect(getRemoteAssertion({ ...approval, rp_id: "me.example" }, challenge.origin, credentials))
      .rejects.toThrow(/RP ID/);
    await expect(getRemoteAssertion({ ...approval, challenge_b64: "AQI=" }, challenge.origin, credentials))
      .rejects.toThrow(/challenge/);
    expect(() => parseApprovalRequest('{"credential_id":"a","credential_id":"b"}')).toThrow(/duplicate/);
    expect(requested).toHaveLength(0);
    await expect(getRemoteAssertion({ ...approval, credentialId: "AQI" }, challenge.origin, credentials))
      .rejects.toThrow(/credential/);
  });
});
