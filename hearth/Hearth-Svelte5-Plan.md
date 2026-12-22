# Hearth · Maison | Svelte 5 implementation plan

**Reproduction baseline 0.2.0 · 22 December 2026 · Europe/Paris**  
Audience — coding agents implementing a private, interactive home console. Start from the companion kit. Keep the visual reference runnable throughout development.

## 1. Run the reference and establish scope

Open `Hearth.html` after extracting the archive. It contains the built Svelte app, theme, icons, geometry and fixtures. It needs no server, credentials, Python, WebGL or remote assets. The private dashboard preview provides a compact equivalent implementation. Use the Svelte source in this kit for engineering work.

For edits, start in the directory containing `package.json`. Use Node 24 (verified with 24.24) and npm, or install dependencies with Bun and run the Node commands directly. Direct versions are pinned. The first dependency install may require network access. Create and review a lockfile in the target repository before enabling CI.

```sh
npm install
npm test
npm run build
node tools/offline.mjs
npm run dev -- --host 127.0.0.1
```

Open the local URL printed by Vite. With packages already installed, `node --test` and `node node_modules/vite/bin/vite.js build` are equivalent verification steps. `tools/offline.mjs` rebuilds the single-file copy from the current production bundle. Rebuild before running it.

| File | Ownership and reproduction rule |
|---|---|
| `index.html`, `src/main.js` | Provide `#hearth-root` and call Svelte 5 `mount` exactly once. |
| `package.json`, `vite.config.js` | Svelte 5.60.2, Lucide Svelte 1.77.0, Vite 7.3.1, Svelte plugin 6.2.4. One IIFE bundle with component CSS included. |
| `src/App.svelte` | Canonical dashboard layout, scoped CSS, fixture state, interactions, camera events, DOM pin projection and render scheduling. |
| `src/house.js` | All geometry, camera, rasterization, lighting, zone locations and pure data helpers. Preserve this dependency-free reference. |
| `house.test.js`, `dashboard.test.js` | Node invariants, render smoke tests, time and weather calendar, Svelte server-rendered markup. These do not simulate browser pointer events. |
| `tools/calibrate.py`, `tools/example.json`, `tools/test_calibrate.py` | Optional offline trace conversion with a synthetic room and six tests. See section 7. |

**Working today.** Four view layers, a rotatable furnished house, Plan mode, 14 interactive locations, conventional room controls, scenes, suggested actions, task entry and event dismissal. The analog and digital clocks use the device's current time in Paris. Hourly energy, weather, room readings, power estimates, calendar, notifications and suggestions are fixtures. The static calendar shows 21–27 December 2026 independently of the clock. Reload resets every edit. No command leaves the page.

**Work to implement.** Persistent data, measured geometry import, live devices, weather retrieval, service integrations, remote relay, history, authentication and real AI. Sections 4–9 specify proposed contracts and defaults. Treat the examples as targets to test with a simulator before any hardware rollout. Separate the simulator and live modes at startup. Never show sample observations as a fallback for disconnected live devices.

## 2. Layout and visual contract

Keep the house as the visual focus. Preserve the existing CSS as the initial baseline. Measure the **container** width after outer padding, including when the UI is embedded.

| Container | Layout |
|---|---|
| Above 900 px | Max outer width 1320 px. Two columns, flexible left and `clamp(265px,30%,335px)` right, 14 px gap. Row 1 holds the energy plot and three stacked totals on the left, clock and forecast on the right. Row 2 holds the house and activity column. Header and scenes span the composition. |
| 716–900 px | Right column 249 px, gap 10 px, energy totals 118 px. Keep all five forecast days on one line. |
| 526–715 px | Single column, clock card first, energy next, then house and two-column activity area. Dial 64 px. |
| 351–525 px | Activity becomes a vertical stack. Give chart totals 98 px, chart height 114 px. Move camera controls beside the view selector. |
| Up to 350 px | Totals 80 px. Suppress decorative icons first. Stack the energy detail labels. Verify 320 px viewport and 200% zoom. |

Use the light/dark pairs already defined in `.villa`. Background #eef4fd / #0b132b, paper #fff / #1c2541, text #101c37 / #f0f6ff, muted text #49617d / #b3c5e1. The stage uses a central slate #3a506b glow, indigo, navy and a 21 px dotted grid. Import #94c9ff, solar #ffcf88, export #c4aeff. Reserve the palette's teal for optional small accents. Communicate signs and status in text too.

Use Segoe UI Variable or system sans, 15 px body, 16 px headings, tabular numerals, 18 px icons, 20 px surfaces, 11 px buttons and a 3 px keyboard focus outline. Color transitions last 160 ms and disappear with reduced motion. Keep the plot, clock, stage and activity regions allocated while loading to prevent layout jumps. Preserve scroll position and keyboard focus across updates.

## 3. Component map and interaction contract

The reference is deliberately self-contained. Extract the following Svelte components one at a time under `src/lib`. Keep a single owner for each state value. Use `$props()` and callback props, keyed `{#each items as item (item.id)}` loops, `$state` for local interaction and `$derived` for values computed from state. Put shared reactive code in `.svelte.js` or `.svelte.ts`. Keep calculations and schemas in plain modules. Use `$effect` only to connect timers, rendering, subscriptions and DOM resources, with teardown.

### 3.1 Header, energy and time

| Component and inputs | Behaviour, output and edge cases |
|---|---|
| `Dashboard` / `Masthead` — home, connection, power, count | Own the selected view and gateway. Show Hearth Maison, current W, number of illuminated zones, and Demo, Live, Delayed or Offline. For remote viewing distinguish cloud connectivity from the home heartbeat. |
| `EnergyPanel` — intervals, selection, coverage | Default to fixture hour 12. Show selected interval in local time. Update the three inline labels when the selection changes. The card totals keep their period. |
| `EnergyPlot` — signed endpoints, `onSelect(startUtc)` | One native button per interval. Click, tap or Enter reads the values. Add Left/Right and Home/End with roving focus for long histories. Keep values available in a table or selectable list on narrow screens. Expose incomplete intervals explicitly. |
| `FlowTotals` — three signed Wh sums | Vertical stack immediately right of chart, ordered Import / Solar / Export. Use matching icons and kWh labels. Keep the top right of the dashboard for the clock. |
| `TimeWeatherCard` / `ClockFace` — instant, zone | First row aligns Paris, 24-hour time and date left, analog dial right. Dial is decorative and hidden from assistive technology. One semantic time element supplies the reading. No ticking live announcements. |
| `ForecastStrip` — days, selected date, `onChoose(date)` | Second row in **the same card**, separated by a fine rule. Title, source and °C, then five equal buttons. Show Today or short weekday, icon, high and low. Show the selected condition, precipitation chance and wind in km/h below. Use `aria-pressed` and one polite detail region. |
| `DayDetail` — proposed expansion | Activating the selected day again or choosing Details opens hourly conditions, precipitation probability, wind, source and update time. Escape closes and restores focus. Weather selections never send device actions. |

The clock reads one instant for both displays. Format with `Intl.DateTimeFormat`, `Europe/Paris`, `hourCycle: 'h23'`. Rotate the short hand by `30*(hour%12)+minute/2` and the long hand by `6*minute` clockwise from 12. At 15:45 the angles are 112.5° and 270°. Keep the dial between 72 and 86 px on desktop. Use the bottom center of each hand as pivot. Poll once per second and publish on minute or day change. Clear the timer on destroy and resync on resume. Never increment a counter to infer wall time.

Use civil dates for day selection. Extract year, month and day in Paris, add calendar days via UTC noon, then format the resulting dates in UTC. A local day can span 23 or 25 hours. The fixture resets to Today at midnight. In live mode preserve a selected future date while it remains available, otherwise select today. Keep forecast selection independent of the agenda.

### 3.2 The house and conventional controls

| Component and inputs | Behaviour and events |
|---|---|
| `HousePanel` / `LevelBar` — levels, selected level and view | Outside, Ground, Upstairs, Basement. Initially Ground, Living room, Inspect, −32° in 3D. A level change selects its first zone. Clear incompatible tools. Switching Plan/3D keeps selection and stored azimuth. |
| `HouseViewport` — scene, pose, visual state | Own only the canvas and its observer. Drag horizontally with a primary pointer, capture until release/cancel. Ignore drag in Plan. Keep vertical page scrolling usable. Handle lost capture and resize. |
| `CameraControls` — pose, `onTurn`, `onReset` | Rotate ±30°. Reset returns to −32° and 3D. Keep all three keyboard accessible. Add zoom with explicit +/− and Fit controls before pinch. Constrain zoom to 1–2.5× and transform both image and pins. |
| `PinLayer` / `ZonePin` — projected anchors, readings, active tool | Real HTML buttons over the canvas, 44 px minimum targets. Show a short leader to each source point. Expose room, current reading and intended action. Selection outline and device activity are separate. Avoid overlapping camera buttons. |
| `ToolBar` — selected tool, available capabilities | Inspect selects and reads temperature. Humidity selects and reads RH. Lights toggles 0/100%. Heat or Cool changes the mode, repeating the active mode turns it off. Hide climate on Outside and Basement. The solar pin always inspects generation. |
| `RoomInspector` — zone ID, reported state, capabilities | Native select changes the room without switching anything, even with an action tool selected. Show measured °C and % RH, data age, capability rows and pending feedback. Preserve the selected room through incoming events. |
| `LightControl` / `CoverControl` — actual %, draft %, `onCommit` | On/Off plus brightness 0–100. Blinds are percent open, 0 fully closed. Display drafts while dragging. Commit on release/change or keyboard settle. Add Stop for a moving blind only when the driver supports it. |
| `ClimateControl` — mode, measured °C, target, limits | Off / Heat / Cool form one enum. Half-degree steps, demo 14–26 °C, disable limits. Adjusting the target while off never starts the unit. Real capabilities supply bounds and supported modes. Respect device lockouts and do not infer compressor activity from a requested mode. |
| `SolarInspector` — production, import/export, outdoor switches | Read-only array. Fixture selects hour 15 and shows 740 W now, instantaneous grid difference, Garden and Porch buttons. In live mode open the latest actual bucket. Never send a light command to PV. |

For a live home keep Inspect the safe default, make the armed tool unmistakable and clear it after navigation away. Allow one-click actuation only for explicitly controllable entities. A blocked or stale pin remains inspectable with a reason. Pin, dropdown, inspector, scene and accepted suggestion all share one command path. A camera drag must never produce a device command.

### 3.3 Activity and scenarios

| Component | Current fixture → next implementation |
|---|---|
| `WeekAgenda` | Seven buttons and selected-day entries or an empty state. Add Previous, Today, Next, event details and refresh. Resolve provider recurrences server-side. Distinguish all-day civil dates from timed events, include overlapping events, convert to Paris only for display. |
| `TaskList` | Toggle form, trim input, reject empty, max 70 characters, add, complete, reopen, remaining count. Add persistent ID, due date, edit and archive with undo. Retain the draft on rejection and announce conflict. |
| `NotificationList` | Newest first, count plus first two visible. Dismiss one. Reference retains up to eight. Add full history, severity, read state, timestamp and a link that opens the entity in Inspect. Dismissing an item never clears the originating alarm. |
| `SuggestionCard` | Current suggestions switch off dining and kitchen lights or open living blinds. Dismiss advances without writes. Live suggestions show why, evidence age, proposed targets, expiry and expected effect. Review the exact changes before approval. Revalidate each target at execution. |
| `SceneBar` / `ActionFeedback` | Footer with Welcome, Movie, Night and All off. One polite result region. In live mode preview affected devices for broad changes, show progress and individual failures. Retry only failed items against fresh revisions. |

**Scene regression values.** Welcome restores brightness in zone-index order to `[85,70,80,0,0,45,0,0,0,0,0,0,80,100]` and enables living heat. Movie sets living to 18%, switches the other lights off and activates the TV effect. Night sets Entrance and Porch to 20%, all other lights off. All off clears every light and HVAC mode. The three presets other than All off leave unspecified climate modes intact. Blinds and targets persist. In production model scenes as explicit patches, compute matches from reported state, and show Mixed after divergences. Never bind All off to essential circuits, security or the controller.

## 4. Data ownership, streams and recovery

### 4.1 Service boundary

Use a common `HomeGateway` interface. A memory-backed implementation reproduces the fixtures. A live implementation talks only to the same-origin Rust UI service. Keep the Svelte component tree identical. Separate transport from the reducer so recorded sequences can be replayed.

```ts
type Cursor = { epoch: string, seq: number }
type Quality = 'ok' | 'stale' | 'missing' | 'error'
type Reading<T> = { value: T | null, observedAt: string, quality: Quality }
type Command = {
  id: string, entityId: string, expectedRevision: number,
  op: 'light.set' | 'climate.set' | 'cover.set' | 'cover.stop',
  args: Record<string, unknown>, expiresAt: string
}
type Delta = Cursor & {
  v: 1, kind: string, id: string, revision: number,
  at: string, commandId?: string, payload: unknown
}
interface HomeGateway {
  snapshot(signal: AbortSignal): Promise<Snapshot>
  subscribe(after: Cursor, onDelta: (event: Delta) => void,
            onGap: () => void): () => void
  submit(cmd: Command, signal: AbortSignal): Promise<Receipt>
  status(id: string, signal: AbortSignal): Promise<Receipt>
}
```

Define `Snapshot` as `{v:1,cursor,serverTime,timeZone,modelVersion,zones,entities,energy,forecast,events,tasks,notices,suggestions,scenes,connected}`. Collections keyed by stable ID except date-ordered forecast and time-ordered energy. `Receipt` contains `id,status,updatedAt,reason?,resultRevision?,children?`. Validate every boundary at runtime including enum membership, ranges, finite numbers, string lengths and collection limits. Decode `unknown` only after matching the event schema. Limit sequence and revision numbers to safe integers or use encoded decimal strings consistently across languages.

- **Zig homed** owns discovery, entity capabilities, live reports, device validation, automation and execution. Start with simulated adapters, then a single Hue light, BLE telemetry, Somfy cover and a reversible Daikin zone as available. Pair explicitly. Map HomeKit aliases to canonical IDs to avoid duplicate controls. No screen logic in drivers.
- **Rust service** owns the versioned browser API, session and per-home permissions, command journal, filtered snapshots, replay and weather/calendar adapters. Keep local IPC private. Use the project's Axum and aws-lc configuration. Use the existing Zig/Rust toolchain targets (0.17+ and 1.100+). Keep hot state in memory and persist configuration, command identity and essential events in SQLite. Daily JSONL archival to HF Buckets runs separately from UI updates.
- **Remote mode** serves UI and API from a private Space. The home initiates an authenticated outbound HTTPS connection to the relay, using an outbound WSS session or an outbound event stream plus POSTs. Remote intents return on that established channel. No home listener exposed to the Internet. On relay loss the local dashboard and local automations continue. Mark remote writes unavailable. Never accumulate physical actions to run on reconnect.
- **Browser** owns camera, focus, active tool, selection, drafts and pending overlays. Keep `entitiesById` and `bindingsByZone` separate. Store last confirmed values apart from requested values. No provider keys, home credentials, raw plans or connection secrets in frontend assets. Authorize access to the model as well as telemetry.

### 4.2 Stream directory

All intervals below are initial policy choices. Tune them from observed driver cadence. Use UTC RFC 3339 instants ending in Z on the wire, ISO local dates for civil-day data, and explicit units. Maintain one multiplexed subscription per dashboard.

| Topic or local source | Key and payload | Cadence, loss and UI policy |
|---|---|---|
| `clock` | Local instant, home time zone | Sample every second, commit on minute change. No server tick. Compare to server time after resume and flag large drift. |
| `gateway.health` | Home connection, last contact, model version | Heartbeat every 15 s. After 45 s without a valid signal mark delayed and suspend physical actions until resynced. |
| `catalog.upsert/delete` | Entity, zone, driver, supported operations and bounds | Snapshot plus changes. Remove invalid selections and subscriptions. Revalidate bindings after firmware updates. Never silently remap a missing device. |
| `entity.reported` | ID, revision, full state, quality, observedAt | Push on change. Initial indoor measurement TTL 5 min, or driver-specific for sleeping BLE. A failed temperature reading displays an em dash. Availability of a switch follows driver health. |
| `command.updated` | Command ID, state, optional reason, result revision | Immediate, ordered and durable. Resolve pending status even if a different tab issued the command. No dropping or merging. |
| `power.sample` | Meter ID and import, export, PV and load W with acquisition time | Target 1 Hz to display. Mark stale beyond 10 s. Keep latest per meter between paint frames. Never use a stale power value to authorize an automation. |
| `energy.bucket` | Meter, startUtc, endUtc, revision, importWh, solarWh, exportWh, complete | Update provisional bucket each minute and replace at closure or correction. Upsert by start instant. Recompute sums for affected period. |
| `forecast.replace` | Location alias, zone, issuedAt, fetchedAt, days | Request on startup when uncached, then every 30 min. Keep last good data with age and retry. Details below. |
| `calendar.upsert/delete` | Provider ID + recurrence occurrence ID, range, title, revision | Sync on change or every 5 min, refresh visible week on reconnect. Retain cached entries with sync age. |
| `task.upsert/delete` | Stable ID, revision, text, completed, dueDate | Immediate after committed mutation. Reconcile concurrent edits using revision. |
| `notice.add/ack` | ID, origin, severity, time, entity link, user acknowledgment | Preserve arrival order and deduplicate by ID. Scope dismissals per user. Load older pages separately. |
| `suggestion.upsert/expire` | ID, evidence, proposed patches, expiry, referenced revisions | Refresh on relevant events. Hide expired actions. A stale proposal requires regeneration. No automatic execution. |
| `scene.progress` | Run ID and per-target results | Show counts and partial failure. Finish only when all targets reach a terminal state or outcome is unknown. |

**Weather adapter.** Configure a provider and coarse locality server-side. The Paris clock alone does not establish a weather location. Normalize the provider into exactly one record per available local date. Use condition codes to select icons, including unknown. The reference uses an index-based icon list only for its immutable fixtures. Reject duplicate dates, inverted ranges, invalid probabilities or negative wind. Explicitly handle missing metrics. Do not equate rain probability with rainfall in mm.

```json
{"location":"home-area","zone":"Europe/Paris","issuedAt":"2026-12-22T06:00:00Z",
 "fetchedAt":"2026-12-22T06:12:00Z","days":[
  {"date":"2026-12-22","condition":"partly_cloudy","highC":9,"lowC":4,
   "precipitationChancePct":20,"windKmh":11}
 ]}
```

Cache by configured location, provider and zone. Define the wind metric consistently, for example daily maximum sustained wind. Derive days from the local calendar. Render five dated slots and placeholders for unavailable days. On timeout, retry with jitter at 1, 5, 15 and 30 minutes, honoring provider backoff. Mark stale after two hours without a successful refresh, hide obsolete forecasts after 24 hours or once their dates pass. Show last successful update, error and Retry. A failed weather request must leave time, energy and device controls usable.

### 4.3 Snapshot and ordered updates

1. `GET /api/v1/snapshot` returns state consistent through the included cursor. Scope epoch and contiguous sequence to the authorized stream. Invalidate the epoch on lost replay history or changed authorization.
2. Open `GET /api/v1/events?after=e7.410` via same-origin SSE. Supply SSE `id` as epoch plus sequence. The service must replay after that cursor and transition to live delivery without gaps. On automatic reconnect honor Last-Event-ID within that epoch. If replay is impossible, emit `reset` and close.
3. Validate version and event body, then compare the cursor. Discard duplicates. On another epoch, malformed data, required unknown event or a gap, pause writes, close the old stream and fetch a fresh snapshot. Ignore responses belonging to an older connection generation. Do not order by a device's wall clock.
4. For contiguous events, advance the cursor even when an older entity revision leaves state unchanged. Keep tombstone revisions to prevent stale resurrection. Coalesce only UI presentation after continuity checks. Never coalesce commands, alarms or bucket corrections. Bound queued data, for example 2,000 events or 2 MiB. On overflow resnapshot.
5. On network loss, show last observations with age. Reconnect using exponential jitter from 1 to 30 s. Reconcile pending IDs via status. Abort outstanding fetches, close event sources and cancel timers on unmount or account change. On sign-out purge cached home data.

```text
id: e7.411
event: entity.reported
data: {"v":1,"epoch":"e7","seq":411,"kind":"entity.reported","id":"light.living","revision":18,"at":"2026-12-22T14:01:03Z","commandId":"demo-c17","payload":{"brightnessPct":35,"quality":"ok","observedAt":"2026-12-22T14:01:02Z"}}

```

### 4.4 Writes and reconciliation

Use `POST /api/v1/commands` with an idempotency key equal to a unique client command ID. Example fixture with revision 17 before the event above.

```json
{"id":"demo-c17","entityId":"light.living","expectedRevision":17,
 "op":"light.set","args":{"brightnessPct":35},"expiresAt":"2026-12-22T14:01:10Z"}
```

Derive an explicit target from fresh reported state. For example, Lights on a pin at 85% proposes 0. A second attempt after a timeout must reuse the same ID and body. Never replay a generic toggle. Use per-entity serialization. While a command is pending, disable repeated taps for that target. For a slider update only the draft as the thumb moves, send the last value on commit, and combine keyboard repeats over 250 ms. Suppress duplicates when blur follows change.

| Stage | Required behaviour |
|---|---|
| Validate | Check session, origin/CSRF, per-entity permission, revision, expiry, local lockouts, supported operation and bounds both at API and controller. Recheck on execution. Limit request rates and never accept arbitrary driver code, shell input or arbitrary URLs. |
| Accept | Journal idempotency key and payload identity before dispatch. Same actor, home, ID and body return the existing receipt. Changed payload under the same ID conflicts. Return 202 accepted. Keep the confirmed reading visible and show pending separately. |
| Confirm | Match the resulting hardware report and command outcome. A report can precede the HTTP response. Merge monotonically by revision and terminal status. If matching telemetry is unavailable label the result sent/unverified. Never claim physical confirmation from HTTP 202. |
| Reject | 403 disables unauthorized operations, 409 refreshes the state and shows the conflicting change, 422 explains invalid input. Roll back the overlay to the newest confirmed state and retain editable drafts. |
| Timeout or restart | After 5 s show Checking and query `GET /api/v1/commands/{id}`. At the driver deadline mark Unknown and request fresh telemetry. Account for slow blinds and HVAC separately. On restart reconcile journal entries against devices before deciding how to proceed. No blind resend. |

Use revision-checked task creates/patches, notice acknowledgments, proposal approval/dismissal and scene runs under `/api/v1/{tasks,notices,suggestions,scenes}`. Give scene steps unique child IDs. Validate the entire plan before dispatch. If one device fails, present confirmed changes and retryable failures. Avoid undoing unrelated intervening manual changes. Voice and AI use the same permission checks and audit journal. Keep personal names, event bodies and precise coordinates out of telemetry.

## 5. Energy accounting and reporting

The reference has 16 closed hourly samples from 00:00 to 16:00 independent of the current time. `energy[i]` holds nonnegative [import, generated, exported, consumed] in Wh. `stack[i]` holds the three signed endpoints. Convert once when rendering.

```text
I = importWh    S = solarWh    E = exportWh
import segment = [0, I]        solar segment = [I, I + S]
export segment = [-E, 0]      net load without storage = I + S - E
y(v) = plotHeight * (upper - v) / (upper - lower)
```

Use the same scale on both sides. Demo upper 3000 Wh and lower −1500 Wh put zero at 2/3 of the height. Example at 12:00, import 0, solar 2580, export −840, consumed 1740 Wh. Period cards show **6.46, 11.91 and −5.35 kWh**. Implied total use is **13.02 kWh**. Never negate the export field twice. Format zero without a minus. W is a rate. kWh is an integral. The fixture estimate is `round(310 + 0.12 × sum(brightnessPct) + 680 × heatingZones + 520 × coolingZones + 72 × movie)` W. It must not rewrite closed history.

Live reporting should read directional meters independently. The demo infers flows from hourly net demand and PV, so at most one direction is nonzero. A real meter can register both directions in the same hour. Add tests for that case. Use meter deltas with reset detection or integrate time-weighted W over known intervals. Show gaps as unknown, label partial coverage and keep incomplete buckets distinct. For batteries include discharge minus charging at a defined common measurement boundary, or show measured load independently.

Build local-day buckets from consecutive Paris midnight instants. Use half-open UTC ranges, including 23 or 25 hours. Distinguish repeated hours with UTC offset. Set live plot bounds from positive and negative maxima rounded outward to readable ticks. Retain a visible zero and handle an all-zero day. Add day/week/month range, keyboard navigation, selected-breakdown table and CSV from the same bucket query. Never downsample by averaging Wh totals.

## 6. Reproduce the house exactly as the reference

### 6.1 Geometry and identifiers

There is no model download. `geometry(cam,home)` builds a small 3D scene from dimensions in metres. The renderer projects surfaces onto a 2D canvas using a depth buffer. The room buttons are ordinary DOM elements positioned with the same camera. Start here even if a future version uses a GPU. Preserve the reference renderer as the comparison and low-resource path.

The front street is toward positive Y, right is positive X in Plan, Z points up. These are local coordinates, independent of compass bearings. Each cutaway resets its floor to z=0 with separate framing. The upper and basement diagrams use local origins. Do not stack them on the ground layer without registration. Each `zones` record is `[displayName, sampleTemperatureC, sampleHumidityPct, x, y, z]`. Index is a reference implementation detail.

| Layer | Index, zone and anchor (x, y, z) in metres | Width, depth, height, look-at Z |
|---|---|---|
| Outside 0 | 11 Solar array (−3.85, 1.82, 4.16), 12 Garden (−8, −2.45, 0.65), 13 Porch (1.5, 7.22, 2.4) | 18.2, 19.5, 7.3, 2.2 |
| Ground 1 | 0 Living room (−3.3, 2.1, 1.05), 1 Dining (−4.85, −4.4, 1.05), 2 Kitchen (−1.47, −4.8, 1.05), 3 CH1 (4.6, 0.38, 1.03), 4 CH2 (4.6, 5.5, 1.03), 5 Entrance (0.88, 4.44, 1) | 13.9, 14.9, 3.1, 1.04 |
| Upstairs 2 | 6 CH3 (1.65, −1.83, 1), 7 CH4 (1.6, 2.03, 1), 8 Bathroom (−1.8, −2, 1) | 7.45, 8.52, 2.8, 1 |
| Basement 3 | 9 Cave 1 (1.78, 0.6, 1), 10 Cave 2 (−1.76, −0.8, 1) | 7.45, 8.52, 2.8, 1 |

**Build order**

1. Allocate `faces` and `shadows`. Track the current room ID explicitly. Use −1 for shared, unlit elements. `face` records polygon vertices, base RGB, shade, room and effect. Keep faces convex or triangulate first. The renderer uses a triangle fan.
2. Call `slab(x1,y1,x2,y2,id,color)` once per rectangular footprint. The lounge is `slab(-5.45,-1.42,-.98,5.95,0)`. Dining and entrance use multiple rectangles. Slab base starts at −0.35 m. Place floor material at z=0, with blue strips around selected rooms. Use the complete coordinate lists in `geometry` for the asymmetric extension, entrance, stairwell and attached bedroom wing.
3. Build orthogonal `wall(x1,y1,x2,y2,id,side,gap,h)` segments. Current thickness 0.17 m, interior height 1.18 m. A nonzero side is the ± outward axis. Far walls reach 2.54 m, near walls cut down to 0.18 m, Plan walls to 0.17 m. Leave door gaps by splitting runs. A positive gap argument inserts a centered **window** on a full-height wall, sill 0.70 m and head 2.24 m. Roller drop = `1.52 × (100 − percentOpen)/100`. Split runs before adding an off-center window. Add a rotated-wall primitive for non-orthogonal segments.
4. Compose furniture from `box`, `round` and `loft`. A loft connects successive horizontal profiles `[z,width,depth,cornerRadius,offsetX,offsetY]` with a consistent vertex count. Use cushions for upholstery, repeated treads for stairs and separate room-tagged lamp emitters. Furniture and plant positions are illustrative. Keep shared walls and unlit wood separate from device-controlled surfaces.
5. Exterior uses independent masses with pale stucco, entrance cladding, a lower wing, a taller bedroom block and four pitched roof sections. `roof(x0,ridgeX,x2,y0,y1,z0,ridgeZ,z2,hip)` interpolates the two slopes, tile strips and fascia. Reuse its exact calls for the silhouette. The reference array is a 2 × 6 illustrative set of panels on the low slope. Its plane is `[-5.77+3.63t, y, 3.1+1.38t+lift]`. Recalculate both plane and pin when editing the roof. Add framed windows, downpipes, hedges, gate and path lights last. Window emitters use the same room state as interior lamps.
6. `shade` accumulates soft ground contact shadows in a 640 × 640 field covering ±10 m at 32 samples/m. Resize bounds if the property grows. Project vertices, triangulate, clip bounding boxes, interpolate barycentric depth and world position. Larger depth wins. Compute material, daylight from blind position, light falloff from the zone, emitter and soft pools. Return a `Uint8ClampedArray` with four channels per pixel. Paint via `putImageData`. Keep transparent background pixels so the CSS stage remains visible.

### 6.2 Camera, projection and pin placement

For each frame compute trigonometry once. Use degrees in UI, radians internally. Plan overrides azimuth to 0 and elevation to 90°. In 3D elevation is 28° for outside and 39° inside. The fixed aspect ratio is 1.23. Here `w,d,h,center` are the framing values above.

```js
const c = Math.cos(azimuth), s = Math.sin(azimuth)
const t = Math.sin(elevation), u = Math.cos(elevation)
const width = Math.abs(c)*w + Math.abs(s)*d
const depth = Math.abs(s)*w + Math.abs(c)*d
const span = Math.max(width*1.03, (depth*t+h*u)*1.23*1.035)
const project = ([x,y,z]) => [
  .5 + (c*x-s*y)/span,
  .51 + ((s*x+c*y)*t-(z-center)*u)*1.23/span,
  (s*x+c*y)*u + z*t
]
```

`.model` is relative, at most 652 CSS px wide. Multiply normalized x/y by actual CSS width and height for pins and by backing dimensions for pixels. A shared `ResizeObserver` updates layout. For each visible anchor start the label 17 px above the projected point. Use half-width 32 px or 40 for PV. For up to 16 passes detect overlap with horizontal separation equal to both half-widths + 3 px and vertical separation 47 px. Move each by 52% of the smaller penetration in opposite directions, then clamp inside the stage with 23 px vertical margins. Draw leader length `hypot(dx,dy)` and angle `atan2(dy,dx)` back to the original point. Compute this list **once per pose** in the extracted version. If labels still conflict, collapse a cluster into an accessible list. Retain the room selector.

Primary pointer down stores x and angle. New azimuth = `(startAngle − 0.55 × deltaX) % 360`. End on up, cancel or lost capture. Schedule at most one animation frame. Render at width 396 during drag, otherwise `clamp(680, round(2 × clientWidth), 1460)` and height `round(width / 1.23)`. Cancel superseded work. Only level, pose, selection, illuminated state, covers, TV and size require new pixels. Climate badges and weather updates are DOM work. If moving rendering to a worker, send a plain snapshot and generation number, keep the latest queued pose, discard obsolete replies, and present pins with the matching frame.

**Full surface interaction extension.** Add a parallel `Uint16Array` pick buffer. Write 0 for background and `1 + pickId` whenever a triangle wins the same depth test. Tag furniture, walls and windows with the appropriate zone or controllable asset. On release within a 5 px movement threshold, map the pointer through the displayed canvas rect to backing pixels, clamp and sample the matching generation. Ignore background, stale frames and drags. A bare surface selects the room in Inspect. Only explicit device targets dispatch actions. Provide an equivalent keyboard list. Add pick tests for occlusion, high DPI, zoom, touch cancellation and a rotated view.

## 7. Build a measured model from plans and photos

Use this path when improving accuracy. The reference is an approximation from the supplied views and plans. No measurement can be certified from those screenshots alone. The helper is an offline coordinate converter. It does not infer a floor plan from a photograph or modify the Svelte scene automatically.

### 7.1 Obtain a clean trace

1. Keep photos and drawings in a private working directory outside the web root. Strip address blocks, names, EXIF and document metadata from working exports. Prefer original vector plans. If using the supplied sideways screenshots rotate 90° counterclockwise to make the title readable. Separate basement, ground and upstairs. Locate the gate on the street side and check that the dining/kitchen extension is at the rear.
2. For a vector PDF use a local vector editor to inspect dimensions or export an SVG. For a photographed sheet, choose four coplanar corners of a known rectangle. Rectify perspective before tracing. Optional Python packages are PyMuPDF for local PDF rasterization and OpenCV for `getPerspectiveTransform` plus `warpPerspective`. Order both point sets top-left, top-right, bottom-right, bottom-left. Use the known aspect ratio of that rectangle for output dimensions. Correct each page independently. A curved book fold may require separate views or a rescan.
3. Mark origin A and B on a long known horizontal baseline, positive X toward the right. Mark a third point C on positive Y directly beneath A at an independently known distance. Use measured lengths in metres, not the printed 1:100 scale on resized screenshots. If these lengths are missing, retain the approximate model. Measure floor heights, wall thicknesses, sill/head heights and roof ridge independently.
4. Trace a simple perimeter per room in consistent order without repeating the first vertex. Use a single convention for wall centerlines or clear interior edges. Trace openings and stairs separately. Record physical sensors at installation height and logical room pins at readable centroids. Distinguish housings mounted on walls from the preferred label offset.
5. Register all levels to common features such as stair corners and vertical exterior walls. Store per-level rigid XY transform and floor Z. Cross-check at least two unused dimensions, stair alignment, adjacency and door swings. Record measured, inferred or illustrative provenance. Initial tolerance goal is max(3 cm, 1% of reference length) for control points. Flag uncertain dimensions for review.

### 7.2 Run the included converter

Python 3.12 standard library only. Run at the kit root. The optional output path must be new.

```sh
python tools/test_calibrate.py
python tools/calibrate.py tools/example.json
python tools/calibrate.py tools/example.json -o example-metres.json
```

The synthetic trace uses A=(100,100), B=(500,100), AB=4 m, C=(100,400), AC=3 m. Scale is 0.01 m/px. A sensor at (300,250) and height 1.1 becomes (2,1.5,1.1). The helper translates by A, projects onto unit AB and its pixel-down perpendicular, scales and rounds to 0.1 mm for deterministic serialization. Numeric precision does not establish survey accuracy. It checks the Y control, finite coordinates, distinct IDs, simple polygons and anchors inside or on a room. It does not check overlaps between rooms, holes, structural validity or inter-floor alignment.

### 7.3 Convert metres into a renderable scene

Implement `tools/compile-model` as a separate build step, with the synthetic example as the first failing fixture. Normalize each traced level to a common origin, then compute a separate view transform for standalone cutaways. For the sample room, subtract (2,1.5) from every XY pair. The floor becomes `slab(-2,-1.5,2,1.5,id)` and the pin becomes `[0,0,1.1]`. Apply that exact transform to walls, openings and furniture. Never center rooms individually when assembling a floor.

Store versioned JSON with fields such as the following. IDs remain stable across renames and reordering.

```json
{
  "schema":1,"units":"m","level":"ground","floorZ":0,
  "rooms":[{"id":"ground.living","outline_m":[[-2,-1.5],[2,-1.5],[2,1.5],[-2,1.5]]}],
  "walls":[{"id":"south","a":[-2,1.5],"b":[2,1.5],"thickness":0.17,"height":2.54}],
  "openings":[{"wall":"south","kind":"window","offset":1.2,"width":1.6,"sill":0.7,"head":2.24}],
  "anchors":[{"id":"pin.living","zone":"ground.living","xyz_m":[0,0,1.1]}]
}
```

This example illustrates one wall. Emit the full perimeter in production. Measure opening offsets along the wall from A to the opening's first edge. Deduplicate shared segments by splitting at intersections and snapping nearby endpoints within an explicit tolerance, initially 5 mm. Reject crossing rooms, ambiguous wall ownership, out-of-bounds openings and orphan IDs. Decompose orthogonal concave footprints into nonoverlapping rectangles or use polygon triangulation. Extrude proper rotated prisms for angled walls. Render selected outlines only on the outer polygon. Emit a sorted deterministic asset, model version and diagnostic overlay. Compare its top-down view with the rectified drawing before accepting a model change.

Keep live bindings in authorized configuration, outside the geometry asset. For example `ground.living` maps to `light.living`, `cover.living`, `climate.living` and `sensor.living.th`. A zone may have several lights. Define a group policy, show mixed state and expose individual controls in the inspector. Validate capabilities when binding. Replacing a device requires explicit rebinding. A missing binding disables just that action.

**Optional high-fidelity path.** Only pursue this if the procedural model limits detail or measured frame time. Use Blender locally in metres with Z up. A background Python script can create named collections per level, extrude wall segments around openings and instance repeated furniture. Put window drives and blinds on independent nodes, origin at the roller. Export GLB with stable zone and asset IDs in custom properties. Verify axis conversion with an asymmetric marker and a 1 m cube. Load through a dedicated renderer adapter, dispose GPU resources on teardown, and project anchors through the exact active camera. Preserve DOM controls and the procedural fallback. Do not send private plans to a model-generation service.

## 8. Delivery plan for coding agents

Use one independently testable change at a time. Write a failing test, implement the minimum change, run the focused suite, then run all regression gates. Record fixture inputs, observed output and remaining uncertainty. Preserve the running demo after every step. Correctness, security, reliability and measured performance take priority in that order.

| Step | First test | Implementation and exit gate |
|---|---|---|
| A · Capture baseline | Run the supplied suites, then add browser assertions for the current card order and every pin. | Save private desktop and mobile references in both themes with a frozen clock. Confirm all actions work without network access in the offline build. |
| B · Extract Svelte components | Assert a forecast selection changes only details and a task edit cannot reset the camera. | Extract clock and energy first, then activity, inspector and viewport. Keep CSS in a shared scoped root or move selectors with child markup. Parent-scoped Svelte CSS will otherwise miss child internals. |
| C · Stable domain store | Reorder zones and replace a device during selection. Assert no action reaches a different entity. | Map the 14 legacy indices to stable IDs once. Add capabilities, fixture gateway, reducer and connection states. Preserve existing behavior with no numeric ID checks in components. |
| D · Model tooling | Convert and center the 4 × 3 m test room. Reject malformed walls and unbound devices. | Add model compiler, registration, diagnostic overlay and per-surface picking. Measure and approve plan alignment. Keep the current house available until the new one passes. |
| E · Read-only data | Inject gaps, duplicate events, an epoch reset, sleeping BLE and slow responses. | Add snapshot, replay, per-field ages and simulated gateway. Compare local and remote displays for the same logged replay. Hold all writes disabled. |
| F · Device actions | Lose an acknowledgment after a command succeeds. Verify one physical change. | Implement journal, explicit targets, conflicts, driver simulator and hardware confirmation. Enable a single approved light first. Gate climate and covers independently. |
| G · Reporting and weather | Simulate both DST transitions, an unavailable provider, missing meter samples and a corrected bucket. | Add closed vs partial intervals, live forecast caching, range controls, accessible history and export. Check calculations against independent fixture totals. |
| H · Activity and scenes | Expire a proposal while open, edit a task in two clients and reject one target in a scene. | Persist activities, add calendar sync, suggestion review, child receipts, dismissals and retry. A suggestion or voice transcript alone must never actuate a device. |
| I · Remote and resilience | Restart the home during an active command, revoke a session and partition the relay. | Verify local continuity, permission boundaries and no duplicate or expired writes. Check logs for private data. Enable remote read access before selected writes. |
| J · Optimize after profiling | Establish frame, memory and stream metrics on the actual wall display and a phone. | Move projection or rasterization off-thread only when needed. Compare against identical scenes and reject visual regressions. Document rollback to the last working renderer. |

Suggested repository split after step B:

```text
src/lib/dashboard/    Dashboard, Masthead, SceneBar, ActionFeedback
src/lib/energy/       EnergyPanel, EnergyPlot, FlowTotals, bucket math
src/lib/time/         TimeWeatherCard, ClockFace, ForecastStrip, civil date helpers
src/lib/house/        HousePanel, LevelBar, HouseViewport, PinLayer, CameraControls
src/lib/controls/     ToolBar, RoomInspector, Light, Cover, Climate, Solar
src/lib/activity/     WeekAgenda, TaskList, NotificationList, SuggestionCard
src/lib/model/        schema, geometry, projection, picking, renderer, worker
src/lib/state/        home.svelte.ts, selection.svelte.ts, reducer, command journal view
src/lib/gateway/      interface, fixtures, decoders, http, event stream, retry
tests/                unit, component, transport, browser, fault injection, profiles
```

Keep the first milestone small. For an agent implementing only the requested clock change, extract `TimeWeatherCard` and `forecastDays`, preserve the current desktop placement, pass a fake instant and forecast as inputs, emit `onChoose(date)` and verify no changes to energy, camera, selected room or tasks. Do not start a backend migration as part of that change.

## 9. Acceptance checklist and gates

### Automated baseline in this kit

- `node --test` runs nine tests. They cover energy flows, time and hand angles, HVAC exclusivity, sample dates, markup, nonempty rendered images, camera projection and visible light/blind/camera effects. `projection.test.js` checks every anchor in both views every 5°. It does not prove that labels never overlap.
- `python tools/test_calibrate.py` runs six tests covering translation and scale, rotation, invalid controls, duplicate IDs, outside anchors and malformed outlines.
- `npm run build` then `node tools/offline.mjs` compiles and packages the offline reference. The latter checks that style, mount and forecast code are present, that the bundle parses and that the shell has no external script or stylesheet dependencies.

### Browser tests to add and run

Use an isolated demo session and a fixed clock before mounting. Target Chromium, WebKit and the user's actual tablet or phone. Freeze animation during visual comparisons. Do not take real-device actions from CI. Record viewport, container size, theme, DPR and browser versions. These are acceptance scenarios, not a claim that browser QA has been completed.

| Scenario | Actions and expected result |
|---|---|
| Clock card | Freeze at 2026-12-22T14:45:00Z. Paris reads 15:45. Dial center is right of the date. Forecast begins below both. Select the second day, expect Showers, 75%, 18 km/h and one pressed button. Advance through local midnight and check the new Today. Test spring and autumn transitions. |
| Signed histogram | Select 12:00. Solar 2.58 and export −0.84 kWh. At 08:00 expect import 1.09 and solar 0.12 stacked. Check zero alignment and unchanged period totals. Use keyboard and touch. |
| Pin equivalence | Select Lights then Living room. 85% becomes Off, inspector and count agree. Repeat for 100%. Change the slider to 35% and confirm label, lighting and estimated W. Change room in the select and confirm no other lamp changes. |
| Climate | Select Cool and tap living. Heat clears. Tap again to switch off. Change setpoint to both bounds. Inspect measured temperature separately. Go to Basement and confirm no climate buttons. |
| Camera | Drag across a room and release outside. Confirm no command. Cancel a touch gesture, rotate ±30°, switch Plan, return to 3D and reset. Verify alignment after resize and orientation change. Keyboard controls must provide equivalent access. |
| Solar and blinds | Select Outside and PV with Lights armed. PV remains read-only. Switch garden from the inspector. Return to Ground, change blinds from 100% to 0%, and compare window height on a far wall. |
| Activity | Pick Sunday and verify the empty state. Reject whitespace tasks. Add and complete a task. Dismiss one notification. Dismiss one proposal without state change. Apply the other and inspect its target. |
| Scenes | Welcome → Movie → Night → All off. Verify exact brightness vector, TV flag and preserved targets. After All off, no light or climate mode stays on. |
| Stream recovery | Replay seq 410, 411, duplicate 411, gap 413. Expect one update, gap recovery, no stale write. Deliver revision 19 before 18. Verify no rollback. Disconnect after acceptance and restore status by ID. |
| Privacy and permissions | Verify access denial for a different home, read-only actor, expired request and tampered capability. Confirm that raw drawings, provider secrets and sensitive traces are absent from static files and diagnostics. |

**Usability gates.** Exercise 320, 390, 715, 716, 900, 901, 1187 and 1440 px, 1× and 2× DPR, dark/light, reduced motion and keyboard-only operation. No horizontal page scroll, clipped unit, overlapping hit target or inaccessible device. For crowded charts provide a separate larger selectable list. Read selected readings without relying on color. Live regions announce user results and failures, not every sensor tick. Restore focus after dismissal.

**Initial performance targets, to measure.** At least 30 fps during a 10 s orbit, input feedback under 100 ms p95, settled image under 250 ms p95, no canvas work from unrelated ticks, and no rising listener count after 100 mount/unmount cycles. Measure on named hardware with warmed caches and fixed canvas width. Report p50/p95 and peak memory alongside the baseline. If the CPU renderer misses a target, first collapse redundant work, reuse typed arrays and lower drag resolution. Then try a worker or GPU path. Do not trade away the fallback or correct hit testing.

**Handoff evidence.** Each change should include the failing test, passing command output, screenshots for changed states, before/after timing when relevant, fixture or schema migration notes, failure behavior and rollback instructions. Keep real home artifacts private. A release to physical devices requires an explicit list of enabled entities and observed confirmation on the intended hardware.

