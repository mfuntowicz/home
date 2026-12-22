# Home UI

Stage 2 browser dashboard for the Home controller: a single static Svelte 5 / SvelteKit build (`ui/build`) served by `home-http` locally and in the private Space.

## Requirements

- Bun 1.5 or newer. There is no Node.js dependency; all package scripts force the Bun runtime.
- No device or network access is needed to install, build, check, or test.

## Commands

| Command | Purpose |
|---|---|
| `bun install` | Install the locked dependencies in `node_modules`. |
| `bun run build` | Sync SvelteKit metadata and emit the static site to `ui/build`. |
| `bun run check` | Run `svelte-kit sync` and `svelte-check` with TypeScript strict mode over sources and tests. |
| `bun run test` | Run the deterministic `bun test` suite. |
| `bun run dev` | Start the local Vite development server through Bun. |
| `bun run preview` | Preview the built static site through Bun. |

The build uses the protocol fixture client only when requested at build/dev time with `VITE_HOME_CLIENT=fixture`. The default is the live same-origin REST + SSE client. The fixture client loads the repository's shared `protocol/v1` JSON files directly; tests assert complete fixture sync so local copies cannot drift.

## Sign in

Open the configured trusted HTTPS address directly in a passkey-capable
browser. The dashboard checks the session before requesting inventory or
starting the event stream.

- **First local use:** enter the single-use code shown on the board console and
  choose **Create owner passkey**. The code expires after five minutes and is
  consumed at the start of the ceremony. Finish the browser prompt within one
  minute. A cancelled registration needs a fresh code.
- **Local sign-in:** use the saved passkey. If it is lost, choose **Recover
  with console code** and use a fresh board-console code. A successful recovery
  replaces the owner passkey and revokes existing sessions. Both paths work
  offline. **Sign out** ends this session; **Revoke all sessions** ends every
  local session. See [authentication and recovery](../docs/auth-and-recovery.md).
- **Private Space:** open the Space address directly in a top-level tab and
  choose **Sign in with Hugging Face**. The Space handles OIDC; a login alone
  does not grant physical control. **Sign out** ends the Space session.

The browser sends same-origin cookies. The client keeps the CSRF token in
memory, reading it from the local auth response or Space session header and
sending `x-csrf-token` on authenticated changes. The UI never puts codes
or credentials in URLs, local storage or session storage.

## Direct dependencies

| Package | Purpose |
|---|---|
| `svelte` | Svelte 5 runtime with runes (`$state`, `$derived`, `$effect`) and `SvelteMap`. |
| `@sveltejs/kit` | SvelteKit routing, app shell, and static build integration. |
| `@sveltejs/adapter-static` | Emits the SvelteKit output as static files in `ui/build` with an `index.html` fallback. |
| `@sveltejs/vite-plugin-svelte` | Compiles Svelte components inside Vite. |
| `vite` | Bundler and development server. |
| `typescript` | Type checker used by `svelte-check`. |
| `svelte-check` | Reports TypeScript and Svelte template diagnostics. |
| `@types/bun` | Types for `bun test` and Bun test APIs. No runtime Node dependency. |

The test suite uses Bun's built-in test runner and fake timers/schedulers/transports; no extra test framework or DOM emulator is installed.

## Network boundary

All network access is behind the typed `HomeClient` interface in `src/lib/api.ts`.

- `src/lib/client.ts` (`createLiveClient`) implements same-origin REST calls and a fetch-based SSE reader for `GET /v1/events`. Request interfaces are validated before sending, responses and SSE events are validated strictly, and HTTP failures are mapped to sanitized `ApiError` bodies (`{code, request_id, message, retryable}`).
- `src/lib/fixtureClient.ts` + `src/lib/fixtures.ts` implement the same interface from the shared `protocol/v1/api/valid` and `protocol/v1/rules/valid` fixtures, plus command deduplication, rule revision checks, setup steps, and event replay/resume.
- `src/lib/json.ts` is a strict JSON parser that rejects duplicate object keys, fractional numbers, unsafe integers, trailing content, and excessive nesting. `src/lib/validate.ts` mirrors every browser REST request/response, SSE event, error, and rule schema in `protocol/v1/schemas/`.
- `src/lib/stream.ts` owns snapshot loading and the event stream state machine: `Last-Event-ID` reconnect resume with bounded backoff, contiguous `event_id` ordering (same-revision deltas, availability and command results are delivered), duplicate/old event dropping, high-water fallback handling after resync, epoch-change handling, and explicit stale/view-only status.
- `src/lib/commands.ts` tracks pending and uncertain commands. A lost acknowledgement queries the existing command ID before presenting any new action; no command is blindly replayed, and at most one outstanding command blocks a target.
- `src/lib/keyed.ts` + `DashboardProjection` in `src/lib/dashboard.ts` reconcile keyed maps in place, replacing only changed values while the page uses `SvelteMap` for fine-grained reactivity.
- `src/lib/capabilities.ts` maps descriptors to controls: boolean → switch, bounded numeric → slider or numeric input, enum → selector, read-only → text or chart, action → explicit button, RGB → three bounded inputs. Climate capabilities are grouped into one card.
- `src/lib/sections.ts` gates views from `GET /v1/session` features. Local discovery, setup, and instance administration require `local_ui`; remote projections never render them.

## Views

- **Rooms**: areas, devices, grouped capability cards, last observation time, availability, pending/uncertain command indicators, and view-only state for stale snapshots.
- **Discovery** (local only): review active and ignored candidates, restore by ID, and see incremental results during a ten-second LAN scan. **Cancel scan updates** stops browser polling; the board can still finish its bounded scan. Review pending relocations against the physical device before confirming the exact interface, address and port. Use **Manual setup** with a compiled integration ID such as `daikin`, or add a discovered candidate. Both paths use the same setup steps and configured-instance controls.
- **Rules**: versioned JSON rules with strict client validation, optimistic concurrency, and delete confirmation via the returned revision.
- **Activity**: history queries by capability, time range, resolution, and cursor paging.
- **Connectivity**: session origin, advertised features, remote control/connectivity feature status, live stream phase, snapshot freshness, epoch/revision, and last successful snapshot time.

### Approve a remote passkey

First provision a separate remote credential through the
[trusted local channel](../docs/auth-and-recovery.md#provisioning-the-remote-credential).
On the local **Connectivity** page, approve only the intended targets and values.
Sign in to the configured private Space in another top-level tab before
starting the challenge. Enter the Space address directly; cross-site links
to the dashboard can be rejected by the server.

1. Locally enter the remote credential ID, HTTPS Space origin and RP ID, then
   choose **Start authorization**.
2. The browser can use the remote passkey only at the configured origin. If
   the origins differ, copy the approval request into **Connectivity → Space
   passkey** on the control-enabled Space. Choose **Use Space passkey**, then
   copy just the signed response back to the local page. No local session
   token, console code or board credential is needed in the Space.
3. Check the displayed fingerprint against your trusted local record and
   confirm the grant locally. At a matching origin the browser prompts for
   the passkey directly. The board verifies the single-use assertion and
   enforces the 60-second challenge lifetime. Start again if it expires.

The handoff between origins is manual. Neither the Space nor this flow
provisions a new remote credential. Revoke a grant or use the kill switch
from the local dashboard.

## Rendering safety

- Device and advertisement strings are rendered only as escaped Svelte text. There is no `{@html}`, no icon fetching, and no URL/href rendering from descriptors or candidates.
- Descriptor enum values and labels are plain option data; read-only values are formatted text or local SVG charts built from numeric rows.
- RGB color styles are generated only from validated integer triples in the 0–255 range.
- Remote sessions hide discovery, setup, credentials, and raw network identifiers at the router/session feature boundary; the UI never requests local-admin endpoints unless `local_ui` is advertised.
- SvelteKit injects a hashed Content Security Policy meta tag into the prerendered shell (scripts limited to self plus SvelteKit's own inline bootstrap hash; connections limited to same-origin).

## Tests

Tests live in `ui/tests/` and cover:

- Strict JSON parsing and rejection of every `protocol/v1/api/invalid` and `protocol/v1/rules/invalid` fixture.
- Complete mapping/sync of every shared `protocol/v1/api/valid` fixture plus rules fixture, and fixture client endpoint behavior.
- Keyed map reconciliation with identity preservation and only-changed writes (plain `Map` and `SvelteMap`).
- Capability-to-control mapping, climate card grouping, read-only/stale gating, pending/uncertain indicators, and suppression of HTML/link/unsafe-color output from malicious descriptor strings.
- Command coordinator lost-acknowledgement query-before-retry behavior and API error mapping.
- SSE parser chunking, live client strict validation, `Last-Event-ID` resume, snapshot fallback on gaps/epoch changes/reconnect exhaustion, and stale view-only status.
- Remote session visibility rules hiding local administration.
- Enrollment, recovery, login and separate Space assertions using fake browser credentials, including wrong-origin and cancelled-prompt denial, session routing, CSRF and revocation.
- Bounded scan refresh and cancellation, manual setup field values, ignored candidate restoration and single-use endpoint confirmation.
