import { ApiError, type HomeClient } from "./api";
import type { SessionResponse } from "./types";

export type BrowserSession =
  | { kind: "ready"; session: SessionResponse }
  | { kind: "local"; enrolled: boolean }
  | { kind: "space" };

/** A signed-in Space never needs to probe a local route. For anonymous
 * sessions only the Space router hides the public owner-status endpoint. */
export async function resolveSession(
  client: Pick<HomeClient, "getSession" | "getAuthSession">,
): Promise<BrowserSession> {
  let session: SessionResponse | undefined;
  try {
    session = await client.getSession();
  } catch (error) {
    if (!(error instanceof ApiError && error.status === 401)) throw error;
  }
  if (session && !session.features.includes("local_ui")) {
    return { kind: "ready", session };
  }

  let status;
  try {
    status = await client.getAuthSession();
  } catch (error) {
    if (!session && error instanceof ApiError && error.status === 404) {
      return { kind: "space" };
    }
    throw error;
  }
  if (!status.authenticated) return { kind: "local", enrolled: status.enrolled };
  // Another tab may have signed in between the two requests.
  return { kind: "ready", session: session ?? await client.getSession() };
}
