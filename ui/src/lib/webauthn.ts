import { parseStrictJson, ProtocolError } from "./json";
import type { RemoteCredentialDisplay } from "./remoteAdmin";
import type { RemoteEnrollChallenge, RemoteWebAuthnAssertion } from "./types";
import {
  validateRemoteEnrollChallenge,
  validateRemoteEnrollStartRequest,
  validateRemoteWebAuthnAssertion,
} from "./validate";

export type PasskeyStore = Pick<CredentialsContainer, "create" | "get">;

export function browserPasskeys(store: PasskeyStore | undefined = globalThis.navigator?.credentials): PasskeyStore {
  if (!store?.create || !store.get) {
    throw new Error("Passkeys need a trusted HTTPS connection and a WebAuthn-capable browser.");
  }
  return store;
}

function decode(value: string): Uint8Array<ArrayBuffer> {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+={0,2}$/.test(value) || value.length % 4 === 1) {
    throw new ProtocolError("Invalid WebAuthn base64url data.");
  }
  const binary = atob(value.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function encode(buffer: ArrayBuffer): string {
  if (!(buffer instanceof ArrayBuffer) || !buffer.byteLength) {
    throw new ProtocolError("Missing WebAuthn credential data.");
  }
  let binary = "";
  for (const byte of new Uint8Array(buffer)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function descriptor(item: PublicKeyCredentialDescriptorJSON): PublicKeyCredentialDescriptor {
  if (item.type !== "public-key") throw new ProtocolError("Invalid WebAuthn credential type.");
  return { ...item, type: item.type, id: decode(item.id), transports: item.transports as AuthenticatorTransport[] | undefined };
}

function publicKeyCredential(credential: Credential | null): PublicKeyCredential {
  if (!credential) throw new Error("The passkey prompt was cancelled.");
  const key = credential as PublicKeyCredential;
  if (key.type !== "public-key" || key.id !== encode(key.rawId)) {
    throw new ProtocolError("Unexpected WebAuthn credential.");
  }
  return key;
}

/** webauthn-rs sends base64url IDs inside the publicKey options, while the
 * browser requires BufferSources. Keep the server's RP and authenticator policy. */
export async function createPasskey(store: PasskeyStore, options: PublicKeyCredentialCreationOptionsJSON) {
  const publicKey = {
    ...options,
    challenge: decode(options.challenge),
    user: { ...options.user, id: decode(options.user.id) },
    excludeCredentials: options.excludeCredentials?.map(descriptor),
  } as PublicKeyCredentialCreationOptions;
  const key = publicKeyCredential(await store.create({ publicKey }));
  const response = key.response as AuthenticatorAttestationResponse;
  return {
    id: key.id,
    rawId: key.id,
    type: "public-key" as const,
    response: {
      clientDataJSON: encode(response.clientDataJSON),
      attestationObject: encode(response.attestationObject),
    },
  };
}

export async function assertPasskey(
  store: PasskeyStore,
  options: PublicKeyCredentialRequestOptionsJSON,
): Promise<RemoteWebAuthnAssertion> {
  const publicKey = {
    ...options,
    challenge: decode(options.challenge),
    allowCredentials: options.allowCredentials?.map(descriptor),
  } as PublicKeyCredentialRequestOptions;
  const key = publicKeyCredential(await store.get({ publicKey }));
  const response = key.response as AuthenticatorAssertionResponse;
  return validateRemoteWebAuthnAssertion({
    id: key.id,
    rawId: key.id,
    type: key.type,
    response: {
      clientDataJSON: encode(response.clientDataJSON),
      authenticatorData: encode(response.authenticatorData),
      signature: encode(response.signature),
      userHandle: response.userHandle == null ? null : encode(response.userHandle),
    },
  });
}

type ApprovalRequest = RemoteEnrollChallenge & { credentialId: string };

/** Only pass the public credential ID and board challenge between tabs. No
 * cookies, owner code, CSRF token, fingerprint or LAN data goes to the Space. */
export function formatApprovalRequest(input: RemoteEnrollChallenge & RemoteCredentialDisplay): string {
  const { challenge_id, challenge_b64, origin, rp_id, expires_utc_ms, credentialId } = input;
  return JSON.stringify({ challenge_id, challenge_b64, origin, rp_id, expires_utc_ms, credential_id: credentialId });
}

export function parseApprovalRequest(text: string): ApprovalRequest {
  const input = parseStrictJson(text);
  if (typeof input !== "object" || !input || Array.isArray(input)) {
    throw new ProtocolError("Expected a board approval request.");
  }
  const { credential_id, ...rest } = input as Record<string, unknown>;
  const challenge = validateRemoteEnrollChallenge(rest);
  const { origin, rp_id } = challenge;
  const start = validateRemoteEnrollStartRequest({ origin, rp_id, credential_id });
  return { ...challenge, credentialId: start.credential_id };
}

export async function getRemoteAssertion(
  approval: ApprovalRequest,
  pageOrigin = window.location.origin,
  store: PasskeyStore = browserPasskeys(),
): Promise<RemoteWebAuthnAssertion> {
  const { origin, rp_id, challenge_b64, credentialId } = approval;
  if (origin !== pageOrigin || !origin.startsWith("https://")) {
    throw new Error("Use the configured HTTPS Space origin for this passkey.");
  }
  const { hostname } = new URL(origin);
  if (hostname !== rp_id && !hostname.endsWith(`.${rp_id}`)) {
    throw new Error("The RP ID does not match this Space.");
  }
  // The board uses standard padded base64 for 32 random bytes, not base64url.
  if (!/^[A-Za-z0-9+/]{43}=$/.test(challenge_b64)) {
    throw new ProtocolError("Invalid board challenge.");
  }
  const assertion = await assertPasskey(store, {
    challenge: challenge_b64.replace(/\+/g, "-").replace(/\//g, "_"),
    rpId: rp_id,
    allowCredentials: [{ type: "public-key", id: credentialId }],
    userVerification: "required",
    timeout: 60_000,
  });
  if (assertion.rawId !== credentialId) throw new Error("The remote credential does not match.");
  return assertion;
}
