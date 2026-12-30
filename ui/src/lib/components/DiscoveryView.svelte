<script lang="ts">
  import { onMount } from "svelte";
  import { ApiError, type HomeClient } from "$lib/api";
  import {
    confirmPendingLocator,
    setCandidateIgnored,
    takeSetupFields,
    unifiGatewayEndpoint,
    watchDiscoveryScan,
  } from "$lib/discovery";
  import type {
    Area,
    Candidate,
    DiscoveryResponse,
    Instance,
    InstancePatchRequest,
    PendingLocator,
    SetupFormField,
    SetupInput,
    SetupStep,
  } from "$lib/types";

  interface Props {
    client: HomeClient;
    areas: Area[];
    canSetup: boolean;
    stale: boolean;
  }

  let { client, areas, canSetup, stale }: Props = $props();

  let discovery = $state<DiscoveryResponse>({ candidates: [], ignored: [] });
  let instances = $state<Instance[]>([]);
  let loading = $state(false);
  let error = $state<string | null>(null);
  let cancelScan = $state<(() => void) | null>(null);
  let scanNotice = $state("");
  let manualIntegration = $state("");
  let instanceBusy = $state<string | null>(null);

  let setupId = $state<string | null>(null);
  let selectedGateway = $state<string | null>(null);
  let setupStep = $state<SetupStep | null>(null);
  let setupBusy = $state(false);
  let setupError = $state<string | null>(null);
  let fieldValues = $state<Record<string, string | boolean>>({});
  let selection = $state("");

  function describeError(cause: unknown): string {
    return cause instanceof Error ? cause.message : "Request failed.";
  }

  function applyStep(step: SetupStep): void {
    setupStep = step;
    fieldValues = {};
    selection = "";
    if (step.type === "selection") {
      const first = step.options[0];
      selection = first ? first.id : "";
    }
  }

  async function loadDiscovery(): Promise<void> {
    error = null;
    try {
      discovery = await client.getDiscovery();
    } catch (cause) {
      error = describeError(cause);
    }
  }

  async function loadInstances(): Promise<void> {
    error = null;
    try {
      const response = await client.getInstances();
      instances = response.instances;
    } catch (cause) {
      error = describeError(cause);
    }
  }

  async function refreshAll(): Promise<void> {
    loading = true;
    await Promise.all([loadDiscovery(), loadInstances()]);
    loading = false;
  }

  onMount(() => {
    void refreshAll();
    return () => cancelScan?.();
  });

  function startScan(): void {
    error = null;
    scanNotice = "Starting scan…";
    cancelScan = watchDiscoveryScan(client, {
      onStart: (id) => { scanNotice = `Scanning… ${id}`; },
      onResults: (results) => { discovery = results; },
      onComplete: () => {
        cancelScan = null;
        scanNotice = "Scan refresh complete.";
      },
      onError: (cause) => {
        cancelScan = null;
        scanNotice = "";
        error = describeError(cause);
      },
    });
  }

  function stopScan(): void {
    cancelScan?.();
    cancelScan = null;
    scanNotice = "Scan updates cancelled. The board may finish its 10-second scan.";
  }

  async function confirmLocator(locator: PendingLocator): Promise<void> {
    loading = true;
    error = null;
    try {
      discovery = await confirmPendingLocator(client, locator);
    } catch (cause) {
      if (cause instanceof ApiError && (cause.status === 409 || cause.status === 422)) {
        // A changed address or expired challenge must never be resubmitted.
        discovery.pending_locators = [];
        await loadDiscovery();
        error ??= "This proposal changed or expired. Review the current relocations.";
      } else {
        error = describeError(cause);
      }
    } finally {
      loading = false;
    }
  }

  async function setIgnored(candidate: Candidate, ignored: boolean): Promise<void> {
    loading = true;
    error = null;
    try {
      discovery = await setCandidateIgnored(client, candidate.id, ignored);
    } catch (cause) {
      error = describeError(cause);
    } finally {
      loading = false;
    }
  }

  async function patchInstance(
    instance: Instance,
    patch: InstancePatchRequest,
  ): Promise<void> {
    instanceBusy = instance.id;
    error = null;
    try {
      const response = await client.patchInstance(instance.id, patch);
      instances = instances.map((item) =>
        item.id === response.instance.id ? response.instance : item,
      );
    } catch (cause) {
      error = describeError(cause);
    } finally {
      instanceBusy = null;
    }
  }

  async function startSetup(integration: string, candidate?: Candidate): Promise<void> {
    if (!canSetup || stale || setupBusy || setupId !== null) return;
    setupBusy = true;
    setupError = null;
    try {
      const response = await client.startSetup({ integration, candidate_id: candidate?.id ?? "manual" });
      selectedGateway = candidate ? unifiGatewayEndpoint(candidate) : null;
      setupId = response.setup_id;
      applyStep(response.step);
      if (response.step.type === "completion") await refreshAll();
    } catch (cause) {
      setupError = describeError(cause);
    } finally {
      setupBusy = false;
    }
  }

  async function submitInput(input: SetupInput): Promise<void> {
    if (!canSetup || setupId === null || setupStep === null || setupBusy || stale) {
      return;
    }
    const currentSetupId = setupId;
    const token = setupStep.step_token;
    setupBusy = true;
    setupError = null;
    try {
      const response = await client.stepSetup(currentSetupId, {
        step_token: token,
        input,
      });
      setupId = response.setup_id;
      applyStep(response.step);
      if (response.step.type === "completion") await refreshAll();
    } catch (cause) {
      setupError = describeError(cause);
    } finally {
      setupBusy = false;
    }
  }

  function submitTypedForm(step: Extract<SetupStep, { type: "typed_form" }>): void {
    try {
      void submitInput(takeSetupFields(step.fields, fieldValues));
    } catch (cause) {
      setupError = describeError(cause);
    }
  }

  function submitSelection(): void {
    if (selection.length === 0) {
      setupError = "Choose an option to continue.";
      return;
    }
    void submitInput({ type: "fields", values: { selection } });
  }

  async function cancelSetup(): Promise<void> {
    if (setupId === null) {
      return;
    }
    setupBusy = true;
    setupError = null;
    fieldValues = {};
    try {
      await client.cancelSetup(setupId);
      setupId = null;
      setupStep = null;
      selectedGateway = null;
      selection = "";
      await loadInstances();
    } catch (cause) {
      setupError = describeError(cause);
    } finally {
      setupBusy = false;
    }
  }

  function updateField(field: SetupFormField, value: string | boolean): void {
    fieldValues[field.name] = value;
  }

  function stringValue(field: SetupFormField): string {
    const value = fieldValues[field.name];
    return typeof value === "string" ? value : "";
  }
</script>

<div class="view">
  <header class="view-head">
    <h2>Discovery and setup</h2>
    <div class="row">
      <button type="button" onclick={() => void refreshAll()} disabled={loading || cancelScan !== null}>
        {loading ? "Refreshing…" : "Refresh"}
      </button>
      {#if cancelScan}
        <button type="button" onclick={stopScan}>Cancel scan updates</button>
      {:else}
        <button type="button" onclick={startScan} disabled={loading || stale}>Scan LAN</button>
      {/if}
    </div>
  </header>

  {#if scanNotice}
    <p class="notice" role="status">{scanNotice}</p>
  {/if}
  {#if error}
    <p class="error" role="alert">{error}</p>
  {/if}

  {#if canSetup && setupId === null}
    <section class="panel" aria-label="Manual setup">
      <h3>Manual setup</h3>
      <form class="row" onsubmit={(event) => {
        event.preventDefault();
        void startSetup(manualIntegration.trim());
      }}>
        <label class="inline-field">
          Integration ID
          <input
            type="text"
            bind:value={manualIntegration}
            required
            pattern="[a-z][a-z0-9_]*"
            placeholder="daikin"
            autocapitalize="none"
            disabled={setupBusy || stale}
          />
        </label>
        <button type="submit" disabled={setupBusy || stale || !manualIntegration.trim()}>
          Start manual setup
        </button>
      </form>
    </section>
  {/if}
  {#if setupError}
    <p class="error" role="alert">{setupError}</p>
  {/if}

  {#if canSetup && setupId !== null && setupStep !== null}
    <section class="setup-card" aria-label="Setup flow">
      {#if selectedGateway && setupStep.type !== "completion"}
        <h3 tabindex="-1" {@attach (heading) => heading.focus()}>Pair with UniFi Network</h3>
        <p>Unverified default gateway: <strong class="mono">{selectedGateway}</strong></p>
        <p>
          Before entering a dedicated read-only API key, compare the SHA-256 fingerprint
          of the console’s leaf certificate with an independent, trusted record.
          If they differ, cancel. Pairing grants read-only access.
        </p>
      {:else}
        <h3>Setup {setupId}</h3>
        <p class="hint">Step token: <span class="mono">{setupStep.step_token}</span></p>
      {/if}
      {#if setupStep.type === "information" || setupStep.type === "physical_button"}
        <p>{setupStep.text}</p>
        <div class="row">
          <button
            type="button"
            disabled={setupBusy || stale}
            onclick={() => void submitInput({ type: "confirmation", confirmed: true })}
          >
            Continue
          </button>
          <button type="button" disabled={setupBusy} onclick={() => void cancelSetup()}>
            Cancel
          </button>
        </div>
      {:else if setupStep.type === "typed_form"}
        <form
          class="form-grid"
          onsubmit={(event) => {
            event.preventDefault();
            if (setupStep?.type === "typed_form") {
              submitTypedForm(setupStep);
            }
          }}
        >
          {#each setupStep.fields as field (field.name)}
            <label class="field">
              <span>{field.label ?? field.name}</span>
              {#if field.kind === "boolean"}
                <input
                  type="checkbox"
                  checked={fieldValues[field.name] === true}
                  disabled={setupBusy}
                  onchange={(event) =>
                    updateField(field, event.currentTarget.checked)}
                />
              {:else if field.kind === "enum"}
                <select
                  value={stringValue(field)}
                  disabled={setupBusy}
                  onchange={(event) =>
                    updateField(field, event.currentTarget.value)}
                >
                  <option value="">Select…</option>
                  {#each field.options ?? [] as option (option.value)}
                    <option value={option.value}>{option.label}</option>
                  {/each}
                </select>
              {:else}
                <input
                  type={field.kind === "secret" || field.kind === "pin"
                    ? "password"
                    : "text"}
                  autocomplete="off"
                  value={stringValue(field)}
                  disabled={setupBusy}
                  oninput={(event) =>
                    updateField(field, event.currentTarget.value)}
                />
              {/if}
            </label>
          {/each}
          <div class="row">
            <button type="submit" disabled={setupBusy || stale}>
              {selectedGateway ? "Pair read-only" : "Submit"}
            </button>
            <button type="button" disabled={setupBusy} onclick={() => void cancelSetup()}>
              Cancel
            </button>
          </div>
        </form>
      {:else if setupStep.type === "selection"}
        <div class="selection-list">
          {#each setupStep.options as option (option.id)}
            <label class="selection-option">
              <input
                type="radio"
                name="setup-selection"
                value={option.id}
                checked={selection === option.id}
                disabled={setupBusy}
                onchange={() => (selection = option.id)}
              />
              <span>{option.label}</span>
            </label>
          {/each}
        </div>
        <div class="row">
          <button type="button" disabled={setupBusy || stale} onclick={submitSelection}>
            Continue
          </button>
          <button type="button" disabled={setupBusy} onclick={() => void cancelSetup()}>
            Cancel
          </button>
        </div>
      {:else if setupStep.type === "completion"}
        <p class="notice" role="status">
          Setup complete for instance <span class="mono">{setupStep.instance_id}</span>.
        </p>
        <button
          type="button"
          onclick={() => {
            setupId = null;
            selectedGateway = null;
            setupStep = null;
          }}
        >
          Done
        </button>
      {:else if setupStep.type === "recoverable_failure"}
        <p class="error" role="alert">{setupStep.message}</p>
        <div class="row">
          {#if setupStep.retryable}
            <button
              type="button"
              disabled={setupBusy || stale}
              onclick={() => void submitInput({ type: "retry" })}
            >
              Retry
            </button>
          {/if}
          <button type="button" disabled={setupBusy} onclick={() => void cancelSetup()}>
            Cancel
          </button>
        </div>
      {/if}
    </section>
  {/if}

  {#snippet candidateList(candidates: Candidate[], ignored: boolean)}
    <ul class="candidate-list">
      {#each candidates as candidate (candidate.id)}
        {const gateway = $derived(unifiGatewayEndpoint(candidate))}
        <li class="candidate-card">
          <div class="candidate-head">
            <strong>{gateway ? "Default gateway" : candidate.instance_name}</strong>
            <span class="badge">{candidate.transport}</span>
          </div>
          {#if gateway}
            <p class="mono">{gateway}</p>
            <p><strong>Unverified UniFi suggestion.</strong> Any router can be the default gateway.</p>
          {:else}
            <p class="meta">
              Integration: {candidate.integrations?.join(", ") ?? candidate.integration}
              · Service: {candidate.service_type}
              {#if candidate.interface}· Interface: {candidate.interface}{/if}
              {#if candidate.port !== undefined}· Port: {candidate.port}{/if}
            </p>
            <p class="meta">
              Addresses: {candidate.addresses.length > 0
                ? candidate.addresses.join(", ")
                : "none"}
            </p>
          {/if}
          <div class="row">
            {#if canSetup && !ignored}
              {#each candidate.integrations ?? [candidate.integration] as integration (integration)}
                <button
                  type="button"
                  disabled={loading || stale || setupBusy || setupId !== null}
                  onclick={() => void startSetup(integration, candidate)}
                >
                  {gateway ? "Add with UniFi Network" : candidate.driver_selection_required ? `Add with ${integration}` : "Add device"}
                </button>
              {/each}
            {/if}
            {#if !gateway}
              <button
                type="button"
                disabled={loading || stale || cancelScan !== null}
                onclick={() => void setIgnored(candidate, !ignored)}
              >
                {ignored ? "Restore" : "Ignore"}
              </button>
            {/if}
          </div>
        </li>
      {/each}
    </ul>
  {/snippet}

  <section class="panel" aria-label="Discovery candidates">
    <h3>Local candidates</h3>
    {#if discovery.candidates.length === 0}
      <p class="hint">No discovery candidates have been reported.</p>
    {:else}
      {@render candidateList(discovery.candidates, false)}
    {/if}
  </section>

  <section class="panel" aria-label="Ignored candidates">
    <h3>Ignored candidates</h3>
    {#if discovery.ignored.length === 0}
      <p class="hint">No discovery candidates are ignored.</p>
    {:else}
      {@render candidateList(discovery.ignored, true)}
    {/if}
  </section>

  <section class="panel" aria-label="Pending relocations">
    <h3>Pending relocations</h3>
    {#if discovery.pending_locators?.length}
      <p class="hint">
        These addresses are unverified. Check the identity and new endpoint against
        the device before confirming. The previous endpoint stays in use until then.
      </p>
      {#each discovery.pending_locators as locator (locator.key)}
        <article class="candidate-card">
          <strong>{locator.integration} · {locator.identity}</strong>
          <p class="meta">Instance: {locator.instance_id} · Service: {locator.service_type}</p>
          <p class="mono">
            Interface: {locator.interface} · Address: {locator.address} · Port: {locator.port}
          </p>
          {#if canSetup}
            <button
              type="button"
              disabled={loading || stale || cancelScan !== null}
              onclick={() => void confirmLocator(locator)}
            >
              Confirm relocation
            </button>
          {/if}
        </article>
      {/each}
    {:else}
      <p class="hint">No endpoint changes await confirmation.</p>
    {/if}
  </section>

  <section class="panel" aria-label="Configured instances">
    <h3>Configured instances</h3>
    {#if instances.length === 0}
      <p class="hint">No instances are configured.</p>
    {/if}
    {#each instances as instance (instance.id)}
      <article class="instance-card">
        <div class="candidate-head">
          <strong>{instance.name ?? instance.id}</strong>
          <span
            class={instance.status === "connected" ? "badge ok" : "badge"}
          >
            {instance.status}
          </span>
        </div>
        <p class="meta">
          Integration: {instance.integration}
          · Device ID: <span class="mono">{instance.id}</span>
        </p>
        <div class="row">
          <label class="inline-field">
            <span>Area</span>
            <select
              value={instance.area_id ?? ""}
              disabled={stale || instanceBusy === instance.id}
              onchange={(event) => {
                const value = event.currentTarget.value;
                void patchInstance(instance, {
                  area_id: value.length === 0 ? null : value,
                });
              }}
            >
              <option value="">Unassigned</option>
              {#if instance.area_id !== undefined &&
                instance.area_id !== null &&
                !areas.some((area) => area.id === instance.area_id)}
                <option value={instance.area_id}>{instance.area_id}</option>
              {/if}
              {#each areas as area (area.id)}
                <option value={area.id}>{area.name}</option>
              {/each}
            </select>
          </label>
          <button
            type="button"
            disabled={stale || instanceBusy === instance.id}
            onclick={() =>
              void patchInstance(instance, { enabled: !instance.enabled })}
          >
            {instance.enabled ? "Disable" : "Enable"}
          </button>
          <button
            type="button"
            disabled={stale || instanceBusy === instance.id}
            onclick={() =>
              void patchInstance(instance, { request_reauthentication: true })}
          >
            Request reauthentication
          </button>
        </div>
      </article>
    {/each}
  </section>
</div>

<style>
  .setup-card {
    padding: 0.75rem;
    background: white;
    border: 1px solid #d3dae3;
    border-radius: 0.35rem;
    overflow-wrap: anywhere;
  }

  .setup-card h3 {
    margin-top: 0;
  }

  .field {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    gap: 0.25rem;
    max-width: 42rem;
    margin-bottom: 0.75rem;
  }

  .field input[type="checkbox"] {
    justify-self: start;
  }
</style>
