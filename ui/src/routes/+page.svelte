<script lang="ts">
  import { onMount } from "svelte";
  import { SvelteMap } from "svelte/reactivity";
  import { ApiError, createDefaultClient } from "$lib/client";
  import { resolveSession, type BrowserSession } from "$lib/auth";
  import {
    buildDeviceView,
    type DeviceView,
    type PendingLookup,
  } from "$lib/capabilities";
  import {
    buildCommandRequest,
    CommandCoordinator,
    indicatorForCommand,
    type PendingCommand,
  } from "$lib/commands";
  import {
    DashboardProjection,
    formatUtcTimestamp,
    type CommandGate,
  } from "$lib/dashboard";
  import {
    summarizeSession,
    visibleSections,
    type SectionId,
  } from "$lib/sections";
  import { StreamController, type StreamStatus } from "$lib/stream";
  import type {
    ApiValue,
    HistoryQuery,
    HistoryResponse,
  } from "$lib/types";
  import OwnerSignIn from "$lib/components/OwnerSignIn.svelte";
  import RoomsView from "$lib/components/RoomsView.svelte";
  import DiscoveryView from "$lib/components/DiscoveryView.svelte";
  import RulesView from "$lib/components/RulesView.svelte";
  import ActivityView from "$lib/components/ActivityView.svelte";
  import ConnectivityView from "$lib/components/ConnectivityView.svelte";

  let account = $state<BrowserSession | null>(null);
  let session = $derived(account?.kind === "ready" ? account.session : null);
  let signingOut = $state(false);
  let mounted = false;
  const client = createDefaultClient({
    onUnauthorized() {
      if (mounted && session !== null) void checkSession();
    },
  });
  const projection = new DashboardProjection({
    areas: new SvelteMap(),
    devices: new SvelteMap(),
    descriptors: new SvelteMap(),
    observations: new SvelteMap(),
  });
  let coordinator = $state.raw(new CommandCoordinator(client, {
    commands: new SvelteMap<string, PendingCommand>(),
  }));

  let sessionError = $state<string | null>(null);
  let pageError = $state<string | null>(null);
  let status = $state<StreamStatus>({
    phase: "idle",
    stale: true,
    epoch: "",
    revision: "0",
    lastEventId: null,
    lastSyncAtMs: null,
    lastError: null,
  });
  let activeSection = $state<SectionId>("rooms");
  let controller: StreamController | null = null;

  let features = $derived(session?.features ?? []);
  let sections = $derived(visibleSections(features));
  let summary = $derived(summarizeSession(features));
  let gate: CommandGate = $derived({
    stale: status.stale,
    phase: status.phase,
  });
  let areas = $derived(Array.from(projection.areas.values()));
  let descriptors = $derived(Array.from(projection.descriptors.values()));

  function pendingFor(target: string): PendingLookup {
    const latest = coordinator.latestForTarget(target);
    return {
      blocking: coordinator.blockingForTarget(target) !== undefined,
      indicator: indicatorForCommand(latest),
      commandId: latest?.commandId ?? null,
    };
  }

  let deviceViews: DeviceView[] = $derived.by(() => {
    const currentGate = gate;
    const views: DeviceView[] = [];
    for (const device of projection.devices.values()) {
      views.push(
        buildDeviceView(
          device,
          projection.descriptorsForDevice(device.id),
          (target) => projection.observations.get(target),
          currentGate,
          pendingFor,
        ),
      );
    }
    return views;
  });

  function describeError(cause: unknown): string {
    if (cause instanceof ApiError) {
      return `${cause.status} ${cause.code}: ${cause.message}`;
    }
    return cause instanceof Error ? cause.message : "Request failed.";
  }

  async function checkSession(): Promise<void> {
    if (!mounted) return;
    account = null;
    sessionError = null;
    pageError = null;
    if (controller) {
      controller.stop();
      controller = null;
      activeSection = "rooms";
      projection.areas.clear();
      projection.devices.clear();
      projection.descriptors.clear();
      projection.observations.clear();
      coordinator = new CommandCoordinator(client, {
        commands: new SvelteMap<string, PendingCommand>(),
      });
    }
    try {
      const next = await resolveSession(client);
      if (!mounted) return;
      account = next;
      if (next.kind !== "ready") return;
    } catch (cause) {
      sessionError = describeError(cause);
      return;
    }

    const streamController = new StreamController({
      client,
      onSnapshot: (snapshot) => {
        projection.applySnapshot(snapshot);
      },
      onEvent: (event) => {
        if (event.type === "command_result") {
          coordinator.applyCommandResult(event);
        }
        projection.applyEvent(event);
      },
      onStatus: (next) => {
        if (next.phase === "live" && status.phase !== "live") {
          void coordinator.reconcilePending();
        }
        status = next;
      },
    });
    controller = streamController;
    streamController.start();
  }

  async function signOut(everywhere: boolean): Promise<void> {
    if (signingOut) return;
    if (everywhere && !window.confirm("Sign out all local owner sessions, including this one?")) return;
    signingOut = true;
    pageError = null;
    try {
      if (everywhere) await client.revokeSessions();
      else await client.logout();
      await checkSession();
    } catch (cause) {
      pageError = describeError(cause);
    } finally {
      signingOut = false;
    }
  }

  onMount(() => {
    mounted = true;
    void checkSession();
    return () => {
      mounted = false;
      controller?.stop();
      controller = null;
    };
  });

  async function sendCommand(target: string, value: ApiValue): Promise<void> {
    pageError = null;
    try {
      const observation = projection.observations.get(target);
      const epoch = projection.epoch.length > 0 ? projection.epoch : status.epoch;
      const revision =
        observation?.revision ??
        (projection.revision.length > 0 ? projection.revision : status.revision);
      const request = buildCommandRequest(target, value, epoch, revision);
      await coordinator.submit(request);
    } catch (cause) {
      pageError = describeError(cause);
    }
  }

  async function checkStatus(commandId: string): Promise<void> {
    await coordinator.refresh(commandId);
  }

  async function loadHistory(capability: string): Promise<HistoryResponse> {
    const end = Date.now();
    const start = Math.max(0, end - 24 * 60 * 60 * 1000);
    const query: HistoryQuery = {
      capability,
      start_utc_ms: start,
      end_utc_ms: end,
      resolution: "5m",
    };
    return client.getHistory(query);
  }
</script>

<div class="app-shell">
  <header class="app-header">
    <div class="brand">
      <h1>Home</h1>
      <span class="session-kind">
        {session === null
          ? "Sign in"
          : summary.localSession
            ? "Local"
            : "Remote"}
      </span>
    </div>
    {#if session}
      <div class="row">
        {#if !summary.localSession}
          <a class="hearth-link" href="/hearth/">Hearth</a>
        {/if}
        <div class={status.stale ? "stream-state stale" : "stream-state live"}>
          <span>
            {status.phase}
            {#if status.stale}· view-only{/if}
          </span>
        </div>
        <button type="button" disabled={signingOut} onclick={() => void signOut(false)}>Sign out</button>
        {#if summary.localSession}
          <button type="button" disabled={signingOut} onclick={() => void signOut(true)}>
            Revoke all sessions
          </button>
        {/if}
      </div>
    {/if}
  </header>

  {#if account?.kind === "local"}
    <main>
      <OwnerSignIn {client} enrolled={account.enrolled} onAuthenticated={checkSession} />
    </main>
  {:else if account?.kind === "space"}
    <main>
      <h2>Private Space sign-in</h2>
      <p>Sign in with the Hugging Face account approved for this Space.</p>
      <a href="/v1/auth/login" data-sveltekit-reload>Sign in with Hugging Face</a>
    </main>
  {:else if account === null}
    <main>
      {#if sessionError}
        <p class="error banner" role="alert">{sessionError}</p>
        <button type="button" onclick={() => void checkSession()}>Check session again</button>
      {:else}
        <p role="status">Checking session…</p>
      {/if}
    </main>
  {:else}
  {#if pageError}
    <p class="error banner" role="alert">{pageError}</p>
  {/if}
  {#if status.stale}
    <p class="view-only-banner banner" role="status">
      Snapshot is stale — controls are view-only.
      Last successful snapshot:
      {status.lastSyncAtMs !== null
        ? formatUtcTimestamp(status.lastSyncAtMs)
        : "never"}.
      {#if status.lastError}
        Stream error: {status.lastError}.
      {/if}
    </p>
  {/if}

  <nav class="tabs" aria-label="Dashboard sections">
    {#each sections as section (section.id)}
      <button
        type="button"
        class={activeSection === section.id ? "active" : ""}
        aria-current={activeSection === section.id ? "page" : undefined}
        onclick={() => (activeSection = section.id)}
      >
        {section.label}
      </button>
    {/each}
  </nav>

  <main>
    {#if activeSection === "rooms"}
      <RoomsView
        {deviceViews}
        {areas}
        onCommand={sendCommand}
        onCheckStatus={checkStatus}
        onLoadHistory={loadHistory}
        historyEnabled={summary.canUseHistory}
      />
    {:else if activeSection === "discovery"}
      <DiscoveryView {client} {areas} canSetup={summary.canSetup} stale={status.stale} />
    {:else if activeSection === "rules"}
      <RulesView {client} />
    {:else if activeSection === "activity"}
      <ActivityView {client} {descriptors} />
    {:else if activeSection === "connectivity"}
      <ConnectivityView
        {client}
        {features}
        {status}
        {descriptors}
        devices={Array.from(projection.devices.values())}
        onRefreshSnapshot={() => controller?.refreshSnapshot()}
      />
    {/if}
  </main>
  {/if}
</div>

<style>
  :global(:root) {
    font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
    color: #1c2430;
    background: #f4f6f8;
    line-height: 1.45;
  }

  :global(body) {
    margin: 0;
  }

  :global(button) {
    font: inherit;
    padding: 0.35rem 0.65rem;
    border: 1px solid #9aa8b8;
    border-radius: 0.35rem;
    background: #ffffff;
    color: inherit;
    cursor: pointer;
  }

  :global(button:disabled) {
    opacity: 0.55;
    cursor: not-allowed;
  }

  :global(input),
  :global(select),
  :global(textarea) {
    font: inherit;
    padding: 0.3rem 0.4rem;
    border: 1px solid #9aa8b8;
    border-radius: 0.3rem;
    background: #ffffff;
    color: inherit;
  }

  :global(.mono) {
    font-family: ui-monospace, "Cascadia Mono", monospace;
    font-size: 0.9em;
  }

  :global(.hint) {
    color: #566476;
    font-size: 0.88rem;
  }

  :global(.meta) {
    color: #465466;
    font-size: 0.88rem;
    margin: 0.25rem 0;
  }

  :global(.error) {
    color: #a11a1a;
    background: #fdecec;
    padding: 0.4rem 0.55rem;
    border-radius: 0.3rem;
    margin: 0.4rem 0;
  }

  :global(.notice) {
    color: #114a2a;
    background: #e6f6ec;
    padding: 0.4rem 0.55rem;
    border-radius: 0.3rem;
  }

  :global(.row) {
    display: flex;
    flex-wrap: wrap;
    gap: 0.5rem;
    align-items: center;
    margin: 0.4rem 0;
  }

  :global(.badge) {
    display: inline-block;
    font-size: 0.78rem;
    padding: 0.1rem 0.45rem;
    border-radius: 999px;
    background: #e3e8ef;
  }

  :global(.badge.ok) {
    background: #d8f0e0;
    color: #11502c;
  }

  :global(.badge.off) {
    background: #fbe0e0;
    color: #7d1818;
  }

  .app-shell {
    max-width: 1100px;
    margin: 0 auto;
    padding: 1rem;
  }

  .app-header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 1rem;
  }

  .brand {
    display: flex;
    align-items: baseline;
    gap: 0.6rem;
  }

  .brand h1 {
    margin: 0;
    font-size: 1.4rem;
  }

  .session-kind {
    color: #4a5868;
    font-size: 0.9rem;
  }

  .hearth-link {
    display: inline-flex;
    align-items: center;
    min-height: 34px;
    padding: 0 0.75rem;
    border-radius: 999px;
    background: #2755a2;
    color: #f2f7ff;
    font-weight: 600;
    text-decoration: none;
  }

  .stream-state span {
    display: inline-block;
    padding: 0.2rem 0.6rem;
    border-radius: 999px;
    font-size: 0.82rem;
    background: #e3e8ef;
  }

  .stream-state.live span {
    background: #d8f0e0;
    color: #11502c;
  }

  .stream-state.stale span {
    background: #fdecc8;
    color: #6d4a00;
  }

  .banner {
    margin: 0.5rem 0;
  }

  .view-only-banner {
    color: #6d4a00;
    background: #fdf3d8;
    padding: 0.45rem 0.6rem;
    border-radius: 0.35rem;
  }

  .tabs {
    display: flex;
    flex-wrap: wrap;
    gap: 0.35rem;
    margin: 0.8rem 0 1rem;
    border-bottom: 1px solid #d3dae3;
    padding-bottom: 0.5rem;
  }

  .tabs button.active {
    background: #1c2430;
    color: #ffffff;
    border-color: #1c2430;
  }
</style>
