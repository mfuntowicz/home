# Hearth · Maison

Svelte 5 dashboard for the private Home Space, with an isolated fixture demo. The canonical source is `src/`; `Hearth.html` is the preserved single-file reference and must not be hand-edited.

## Requirements

- Bun 1.5 or newer
- No backend, credentials, network service, Python, WebGL or remote assets are needed by the demo

## Commands

Install the pinned dependencies:

```sh
bun install
```

Run the Vite development server on the loopback interface:

```sh
bun run dev
```

Run the preserved kit suites plus the domain, session, projection and model tests:

```sh
bun test
```

With the development server running, open `/tests/browser.html` on its loopback URL in a browser. This optional, isolated demo page mounts a fixed Paris clock and checks keyboard focus, keyed updates, the forecast, every room pin, responsive card order and hit areas from 320 to 1440 px. It displays the result and unmounts the dashboard. It does not drive real touch hardware.

Open `/tests/browser.html?live` for a synthetic, read-only dashboard with
both charts and expanded device activity. Resize the window to check the
layout; the result is in the page’s `output` element. No board is contacted.

Build the production IIFE bundle and synthetic model together:

```sh
bun run build
```

After a successful build, produce **`dist/Hearth.html`**. Open it directly from disk. The script checks the bundle and both model artifacts first; it never replaces the kit's `Hearth.html`.

```sh
bun run offline
```

Only the initial package install needs a package registry. Compilation, tests and offline packaging use local files. The app does not fetch the model or any other asset at runtime.

## Synthetic model compiler

Run just the model step, print the deterministic JSON to standard output, or run its focused tests:

```sh
bun run compile-model
bun tools/compile-model tools/example.json
bun test tests/model.test.js
```

`bun run compile-model` writes `dist/model.json` and a top-down diagnostic `dist/model.svg`. The equivalent explicit command is:

```sh
bun tools/compile-model tools/example.json -o dist/model.json --overlay dist/model.svg
```

The trace is entirely synthetic. A 400 px baseline represents 4 m. The independent 3 m Y control must agree within the greater of 3 cm or 1%. The trace uses pixel pairs for room outlines, anchor positions and directed wall endpoints; all dimensions, opening offsets from endpoint A, anchor heights and `floorZ` are metres. `registration.rotationDeg` rotates about the calibrated origin before `translation_m` places the level in common coordinates.

Each level has one cutaway center, saved as `viewCenter_m`. Add it back to local XY to recover registered coordinates. In the example the compiler subtracts `(2, 1.5)` throughout: the outline spans `(-2, -1.5)` to `(2, 1.5)` and `sample.temp` is at `(0, 0, 1.1)`. It snaps perimeter endpoints within 5 mm, splits room boundaries at shared corners, requires one explicit wall per resulting segment and rejects inconsistent IDs, crossing rooms, misplaced anchors, unsupported units, device bindings and invalid or overlapping openings. The JSON uses 0.1 mm rounding, sorted IDs and a content-derived `modelVersion`. Precision is not a claim of survey accuracy.

The diagnostic is a separate review aid, **not** a replacement for the dashboard's reference house. Do not place private traces, photographs, device mappings or credentials under the app or its output directory.

## Structure

- `src/App.svelte` — root layout and shared baseline theme.
- `src/lib/dashboard`, `energy`, `time`, `house`, `controls`, `activity`, `janitor` — Svelte 5 components using rune props and callback props.
- `src/lib/domain/ids.js` — the one-time mapping from the 14 legacy zone indices to stable IDs. Entities and zone bindings are separate.
- `src/lib/domain/contracts.js` — runtime snapshot, cursor, command, delta and receipt validation.
- `src/lib/domain/reducer.js` — pure snapshot application, ordered delta replay, duplicate/gap/epoch handling and revision/tombstone protection.
- `src/lib/domain/fixtureGateway.js` — memory-backed `HomeGateway` with journal replay, idempotent commands and status lookup.
- `src/lib/session/home.svelte.js` — the single reactive owner shared by the dashboard; camera gestures are isolated from command submission.
- `src/house.js` — dependency-free reference geometry and CPU renderer, with an optional parallel surface-ID buffer. A bare surface tap only enters Inspect; movement, cancellation, stale frames and background never trigger commands.
- `tools/compile-model`, `tools/model.js` — offline metric conversion, validation, floor triangulation, deterministic geometry and diagnostic output.
- `tests/` — domain, gateway fault injection, real Svelte session, picking, synthetic model and browser invariants. The original root kit tests are unchanged.

The Vite demo and offline file use synthetic fixtures. Reloading resets edits.

## Using Home

Hearth is the frontend codename from `Hearth-Svelte5-Plan.md`; the Space
deploys it directly at `/` and brands the visible UI as Home. It probes the
same-origin `/v1/session` endpoint. After Hugging Face sign-in, Home shows
the Ventuno Q's filtered devices and recent activity, including
signals with no matching room in the house model. It subscribes to
`/v1/events` before loading `/v1/snapshot` and reconnects automatically.
If the board or Space is unavailable, the dashboard never substitutes demo
readings. Only Vite development and the offline file use the fixture gateway.

Switch between Overview, Lights, Climate and Network without losing your
conversation or house selection. Filter rooms by floor in Lights or Climate;
select a room name to locate its pin without operating a device.

Press `/` to focus **Ask Janitor**, Enter to send and Shift+Enter for a new
line. Expand for a longer answer and press Escape to restore the dashboard.
The conversation stays in the page, not browser storage. Each live question
stands alone and passes through the private Space to the board. Do not enter
secrets. [Janitor is optional](../docs/space.md#optional-janitor); only the
demo uses simulated replies.

Questions such as “Which lights are on?” do not require a control grant.
For a proposed change, check the device and both values, then **Confirm**
or **Cancel**. Text alone never operates a device. Live changes require a
current board grant; a changed reading or expired review blocks approval.
Pending is not confirmation. If the outcome is unknown, check the device
rather than sending the action again.

For a [configured two-channel Shelly Pro EM](../docs/space.md#environment-space),
the roof shows solar production, the header shows home consumption, and the
grid pin shows net import or export, all in watts. The
four power cards inside Energy update even before the first chart interval.
Consumption adds solar and grid import. The home load in the header also
subtracts grid export.
The chart stacks solar and import above zero and draws export below zero.
Switch between hourly and 15-minute bars. Hover, tap or use the arrow keys
to read an interval. The legend shows energy accumulated over the measured
portion of the last 24 hours, in Wh below 1 kWh and kWh for larger totals.
Partial means less than a day of usable readings. Enable
[board history](../docs/space.md#rolling-board-history) to restore these
totals on a fresh Space.

In Network, the live DNS chart shows aggregate activity. Served
queries are above zero, filter blocks below. The three cards cover the same
24 hours as the bars. Failed or access-denied queries count towards the total
but are neither successful answers nor filter blocks. Only aggregate counts
leave the board. Per-device network counts, simulated room controls and
scenes are demo-only.

With the [optional Open-Meteo forecast](../docs/space.md#optional-open-meteo-forecast),
the clock shows the configured town and the next five days in Europe/Paris
time. Select a day to see conditions, precipitation probability and maximum
wind. The Ventuno refreshes the forecast hourly, even with no browser open.

The simulator has no live Rust/Zig
transport, durable journal, real device confirmation, persistent activity data
or live weather/calendar providers. The offline forecast uses only daily
fixture metrics. The model pipeline expects rectified traces and explicit
registration; it does not infer plans from images, certify alignment, model
holes or import a measured house into the renderer. Real touch, browser/theme
and performance comparisons still require device verification.
