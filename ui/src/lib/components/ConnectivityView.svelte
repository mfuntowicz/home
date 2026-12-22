<script lang="ts">
  import { formatUtcTimestamp } from "$lib/dashboard";
  import { localRemoteAdminVisible, summarizeSession } from "$lib/sections";
  import type { HomeClient } from "$lib/api";
  import SpaceAssertion from "./SpaceAssertion.svelte";
  import { formatApprovalRequest, getRemoteAssertion } from "$lib/webauthn";
  import {
    formatRemoteAllowedValues,
    formatRemoteGrantExpiry,
    killSwitchRequest,
    parseRemoteAssertionText,
    remoteCredentialDisplay,
    remoteGrantDisplay,
    remoteKillSwitchLabel,
    remotePolicyEditable,
    remoteTargetOptions,
    validateRemoteEnrollmentFinish,
    validateRemoteEnrollmentStart,
    validateRemotePolicyDraft,
    type RemoteCredentialDisplay,
    type RemoteGrantDisplay,
    type RemoteTargetOption,
  } from "$lib/remoteAdmin";
  import type { StreamStatus } from "$lib/stream";
  import type {
    ApiValue,
    Descriptor,
    Device,
    RemoteEnrollChallenge,
    RemoteStatusResponse,
  } from "$lib/types";

  interface Props {
    client: HomeClient;
    features: string[];
    status: StreamStatus;
    descriptors: Descriptor[];
    devices?: Device[];
    onRefreshSnapshot: () => void;
  }

  let {
    client,
    features,
    status,
    descriptors,
    devices = undefined,
    onRefreshSnapshot,
  }: Props = $props();

  let summary = $derived(summarizeSession(features));
  let remoteAdminVisible = $derived(localRemoteAdminVisible(features));
  let targetOptions = $derived(remoteTargetOptions(descriptors, devices));
  let lastSync = $derived(
    status.lastSyncAtMs !== null
      ? formatUtcTimestamp(status.lastSyncAtMs)
      : "never",
  );

  let remoteStatus = $state.raw<RemoteStatusResponse | null>(null);
  let remoteLoading = $state(false);
  let remoteError = $state<string | null>(null);
  let remoteNotice = $state<string | null>(null);
  let policyBusy = $state(false);
  let revokeBusy = $state<string | null>(null);
  let killBusy = $state(false);
  let enrollmentBusy = $state(false);
  let enrollmentError = $state<string | null>(null);
  let challenge = $state<(RemoteEnrollChallenge & RemoteCredentialDisplay) | null>(null);
  let grantDisplay = $state<RemoteGrantDisplay | null>(null);
  let credentialId = $state("");
  let origin = $state("");
  let rpId = $state("");
  let assertionText = $state("");
  let fingerprintConfirmed = $state(false);
  let policyEnabled = $state(false);
  let selectedTargets = $state<Record<string, ApiValue[]>>({});
  let textValues = $state<Record<string, string>>({});
  let remoteInitialized = $state(false);
  let remoteBusy = $derived(remoteLoading || policyBusy || killBusy);
  let policyDisabled = $derived(!remotePolicyEditable(remoteStatus, status.stale, remoteBusy));
  let authorizationDisabled = $derived(policyDisabled || !remoteStatus?.enabled || enrollmentBusy);

  $effect(() => {
    if (remoteAdminVisible && !remoteInitialized) {
      remoteInitialized = true;
      void loadRemoteStatus();
    }
  });

  function describeError(cause: unknown): string {
    if (cause instanceof Error) {
      return cause.message;
    }
    return "Request failed.";
  }

  function selectedValues(target: string): ApiValue[] {
    return selectedTargets[target] ?? [];
  }

  function textFor(target: string): string {
    return textValues[target] ?? "";
  }

  function updateTextValue(target: string, value: string): void {
    textValues = { ...textValues, [target]: value };
  }

  function optionFor(target: string): RemoteTargetOption | undefined {
    return targetOptions.find((option) => option.target === target);
  }

  function isTargetSelected(target: string): boolean {
    return selectedTargets[target] !== undefined;
  }

  function grantExpiry(expiresMonoMs: number): string {
    return formatRemoteGrantExpiry(expiresMonoMs);
  }

  function toggleTarget(option: RemoteTargetOption): void {
    const next = { ...selectedTargets };
    if (next[option.target] === undefined) {
      const values =
        option.input.kind === "boolean"
          ? [false]
          : option.input.kind === "climate"
            ? ["off"]
            : [];
      next[option.target] = values;
    } else {
      delete next[option.target];
    }
    selectedTargets = next;
  }

  function toggleBooleanValue(target: string, value: boolean): void {
    const current = selectedValues(target);
    const next = current.includes(value)
      ? current.filter((item) => item !== value)
      : [...current, value];
    selectedTargets = { ...selectedTargets, [target]: next };
  }

  function toggleClimateValue(target: string, value: string): void {
    const current = selectedValues(target);
    const next = current.includes(value)
      ? current.filter((item) => item !== value)
      : [...current, value];
    selectedTargets = { ...selectedTargets, [target]: next };
  }

  function applyRemoteStatus(next: RemoteStatusResponse): void {
    remoteStatus = next;
    if (next.kill_switch || !next.enabled) clearChallenge();
    policyEnabled = next.enabled;
    const nextSelected: Record<string, ApiValue[]> = {};
    const nextText: Record<string, string> = {};
    for (const target of next.targets) {
      nextSelected[target.target] = structuredClone(target.allowed_values);
      const option = optionFor(target.target);
      if (option?.input.kind === "numeric_range") {
        const values = target.allowed_values;
        nextText[target.target] =
          values.length === 2 &&
          typeof values[0] === "number" &&
          typeof values[1] === "number"
            ? `${values[0]}, ${values[1]}`
            : "";
      } else if (option?.input.kind === "rgb") {
        const first = target.allowed_values[0];
        nextText[target.target] = Array.isArray(first)
          ? first.join(", ")
          : "";
      }
    }
    selectedTargets = nextSelected;
    textValues = nextText;
    if (next.grants.length === 0) {
      grantDisplay = null;
    }
  }

  async function loadRemoteStatus(): Promise<void> {
    remoteLoading = true;
    remoteError = null;
    try {
      const next = await client.getRemoteStatus();
      applyRemoteStatus(next);
    } catch (cause) {
      remoteStatus = null;
      remoteError = describeError(cause);
    } finally {
      remoteLoading = false;
    }
  }

  async function savePolicy(): Promise<void> {
    if (policyDisabled) return;
    remoteError = null;
    remoteNotice = null;
    let request;
    try {
      request = validateRemotePolicyDraft(
        policyEnabled,
        selectedTargets,
        textValues,
        targetOptions,
      );
    } catch (cause) {
      remoteError = describeError(cause);
      return;
    }
    policyBusy = true;
    try {
      await client.putRemotePolicy(request);
      clearChallenge();
      remoteNotice = "Remote control policy saved.";
      await loadRemoteStatus();
    } catch (cause) {
      remoteError = describeError(cause);
    } finally {
      policyBusy = false;
    }
  }

  async function toggleKillSwitch(): Promise<void> {
    const current = remoteStatus;
    if (current === null || remoteBusy || status.stale) {
      return;
    }
    remoteError = null;
    remoteNotice = null;
    killBusy = true;
    try {
      await client.setRemoteKillSwitch(killSwitchRequest(current.kill_switch));
      clearChallenge();
      remoteNotice = current.kill_switch
        ? "Kill switch released; remote control remains disabled."
        : "Kill switch engaged; grants revoked and connector stopped.";
      await loadRemoteStatus();
    } catch (cause) {
      // A lost response does not imply the switch stayed released.
      remoteStatus = null;
      remoteError = describeError(cause);
    } finally {
      killBusy = false;
    }
  }

  async function revokeGrant(grantId: string): Promise<void> {
    remoteError = null;
    remoteNotice = null;
    revokeBusy = grantId;
    try {
      await client.revokeRemoteGrant({ grant_id: grantId });
      remoteNotice = `Revoked grant ${grantId}.`;
      await loadRemoteStatus();
    } catch (cause) {
      remoteError = describeError(cause);
    } finally {
      revokeBusy = null;
    }
  }

  function clearChallenge(): void {
    challenge = null;
    assertionText = "";
    fingerprintConfirmed = false;
  }

  async function startEnrollment(): Promise<void> {
    if (authorizationDisabled) return;
    clearChallenge();
    remoteNotice = null;
    enrollmentError = null;
    remoteError = null;
    enrollmentBusy = true;
    try {
      const request = validateRemoteEnrollmentStart({
        credential_id: credentialId,
        origin,
        rp_id: rpId,
      });
      const credential = await remoteCredentialDisplay(request.credential_id);
      const next = await client.startRemoteEnrollment(request);
      if (next.origin !== request.origin || next.rp_id !== request.rp_id) {
        throw new Error("The board returned a different Space origin or RP ID.");
      }
      challenge = { ...next, ...credential };
      grantDisplay = null;
      origin = next.origin;
      rpId = next.rp_id;
      remoteNotice = `Challenge ${next.challenge_id} issued; expires ${formatUtcTimestamp(next.expires_utc_ms)}.`;
    } catch (cause) {
      enrollmentError = describeError(cause);
    } finally {
      enrollmentBusy = false;
    }
  }

  async function finishEnrollment(): Promise<void> {
    const pending = challenge;
    if (!pending || authorizationDisabled || !fingerprintConfirmed) return;
    enrollmentError = null;
    remoteError = null;
    enrollmentBusy = true;
    try {
      const assertion = pending.origin === window.location.origin
        ? await getRemoteAssertion(pending)
        : parseRemoteAssertionText(assertionText);
      if (challenge !== pending || policyDisabled || !remoteStatus?.enabled) {
        throw new Error("The challenge changed or the connection is stale. Start again.");
      }
      const request = validateRemoteEnrollmentFinish({
        challenge_id: pending.challenge_id,
        credential_id: pending.credentialId,
        assertion,
      });
      // The board may consume a challenge even if the response is lost.
      clearChallenge();
      const issued = await client.finishRemoteEnrollment(request);
      grantDisplay = remoteGrantDisplay(issued, pending);
      remoteNotice = "Remote passkey verified and control grant issued.";
      await loadRemoteStatus();
    } catch (cause) {
      enrollmentError = describeError(cause);
    } finally {
      enrollmentBusy = false;
    }
  }
</script>

<div class="view">
  <header class="view-head">
    <h2>Remote connectivity status</h2>
    <button type="button" onclick={onRefreshSnapshot}>
      Refresh snapshot
    </button>
  </header>

  <section class="panel" aria-label="Session">
    <h3>Session</h3>
    <dl class="status-list">
      <dt>Session origin</dt>
      <dd>{summary.localSession ? "Local" : "Remote projection"}</dd>
      <dt>Local administration</dt>
      <dd>
        {summary.localSession
          ? "Available on this local session"
          : "Hidden in the remote projection"}
      </dd>
      <dt>Remote control grants</dt>
      <dd>
        {summary.remoteControlAdvertised
          ? "Advertised by the server session"
          : "Not advertised by this session"}
      </dd>
      <dt>Home connector</dt>
      <dd>
        {features.includes("remote_connectivity")
          ? "Reported connected by the server session"
          : "Not reported by this session"}
      </dd>
      <dt>Advertised features</dt>
      <dd>
        {#if features.length === 0}
          none
        {:else}
          {features.join(", ")}
        {/if}
      </dd>
    </dl>
    {#if !summary.localSession}
      <p class="hint">
        Credentials, raw network identifiers, discovery, setup and instance
        administration are excluded from the remote projection.
      </p>
    {/if}
  </section>

  {#if !summary.localSession && summary.remoteControlAdvertised}
    <SpaceAssertion />
  {/if}

  {#if remoteAdminVisible}
    <section class="panel" aria-label="Remote control administration">
      <header class="section-head">
        <h3>Remote control</h3>
        <div class="row">
          <button
            type="button"
            disabled={remoteBusy}
            onclick={() => void loadRemoteStatus()}
          >
            {remoteLoading ? "Refreshing…" : "Refresh remote status"}
          </button>
          <button
            type="button"
            disabled={remoteBusy || status.stale || remoteStatus === null}
            onclick={() => void toggleKillSwitch()}
          >
            {remoteKillSwitchLabel(remoteStatus?.kill_switch === true)}
          </button>
        </div>
      </header>

      {#if remoteError}
        <p class="error" role="alert">{remoteError}</p>
      {/if}
      {#if remoteNotice}
        <p class="notice" role="status">{remoteNotice}</p>
      {/if}
      {#if status.stale}
        <p class="hint">Snapshot is stale — remote administration is view-only.</p>
      {/if}

      {#if remoteStatus === null}
        <p class="hint">
          {remoteLoading ? "Loading remote control status…" : "Remote status not loaded."}
        </p>
      {:else}
        <dl class="status-list">
          <dt>Remote control</dt>
          <dd>{remoteStatus.enabled ? "Enabled" : "Disabled"}</dd>
          <dt>Kill switch</dt>
          <dd>{remoteStatus.kill_switch ? "Engaged" : "Released"}</dd>
          <dt>Connector</dt>
          <dd>{remoteStatus.connector_connected ? "Connected" : "Disconnected"}</dd>
          <dt>Policy version</dt>
          <dd class="mono">{remoteStatus.policy_version}</dd>
        </dl>
        {#if remoteStatus.kill_switch}
          <p class="hint">Release the kill switch before editing remote policy.</p>
        {/if}

        <form
          class="policy-form"
          onsubmit={(event) => {
            event.preventDefault();
            void savePolicy();
          }}
        >
          <label class="inline-field">
            <input
              type="checkbox"
              checked={policyEnabled}
              disabled={policyDisabled}
              onchange={(event) => (policyEnabled = event.currentTarget.checked)}
            />
            Enable remote control for selected targets
          </label>

          {#if targetOptions.length === 0}
            <p class="hint">No writable light or approved HVAC targets are available.</p>
          {:else}
            <ul class="remote-target-list">
              {#each targetOptions as option (option.target)}
                <li class="remote-target-card">
                  <label>
                    <input
                      type="checkbox"
                      checked={isTargetSelected(option.target)}
                      disabled={policyDisabled}
                      onchange={() => toggleTarget(option)}
                    />
                    <span>{option.label}</span>
                    <span class="badge">{option.kind}</span>
                  </label>
                  {#if isTargetSelected(option.target)}
                    {#if option.input.kind === "boolean"}
                      <div class="row">
                        {#each option.input.options as choice (choice.value)}
                          <label>
                            <input
                              type="checkbox"
                              checked={selectedValues(option.target).includes(choice.value)}
                              disabled={policyDisabled}
                              onchange={() => toggleBooleanValue(option.target, choice.value)}
                            />
                            {choice.label}
                          </label>
                        {/each}
                      </div>
                    {:else if option.input.kind === "climate"}
                      <div class="row">
                        {#each option.input.options as choice (choice.value)}
                          <label>
                            <input
                              type="checkbox"
                              checked={selectedValues(option.target).includes(choice.value)}
                              disabled={policyDisabled}
                              onchange={() => toggleClimateValue(option.target, choice.value)}
                            />
                            {choice.label}
                          </label>
                        {/each}
                      </div>
                    {:else}
                      <label class="field">
                        <span>{option.input.label}</span>
                        <input
                          type="text"
                          value={textFor(option.target)}
                          disabled={policyDisabled}
                          oninput={(event) => updateTextValue(option.target, event.currentTarget.value)}
                        />
                      </label>
                    {/if}
                  {/if}
                </li>
              {/each}
            </ul>
          {/if}

          <div class="row">
            <button type="submit" disabled={policyDisabled}>
              {policyBusy ? "Saving…" : "Save remote policy"}
            </button>
          </div>
        </form>

        <section class="subpanel" aria-label="Configured remote targets">
          <h4>Configured targets</h4>
          {#if remoteStatus.targets.length === 0}
            <p class="hint">No remote targets are configured.</p>
          {:else}
            <ul class="remote-target-list">
              {#each remoteStatus.targets as target (target.target)}
                <li>
                  <strong>{target.target}</strong>
                  <span class="badge">{target.kind}</span>
                  <span>{formatRemoteAllowedValues(target.allowed_values, target.kind)}</span>
                </li>
              {/each}
            </ul>
          {/if}
        </section>

        <section class="subpanel" aria-label="Remote grants">
          <h4>Active grants</h4>
          {#if remoteStatus.grants.length === 0}
            <p class="hint">No active remote grants.</p>
          {:else}
            <ul class="remote-target-list">
              {#each remoteStatus.grants as grant (grant.grant_id + grant.target)}
                <li>
                  <strong>{grant.grant_id}</strong>
                  <span>{grant.target}</span>
                  <span>{grantExpiry(grant.expires_mono_ms)}</span>
                  <button
                    type="button"
                    disabled={revokeBusy === grant.grant_id || status.stale || killBusy}
                    onclick={() => void revokeGrant(grant.grant_id)}
                  >
                    Revoke
                  </button>
                </li>
              {/each}
            </ul>
          {/if}
        </section>
      {/if}
    </section>

    <section class="panel" aria-label="Remote passkey authorization">
      <h3>Remote passkey authorization</h3>
      <p class="hint">
        Use the separate remote credential provisioned on the board through a trusted
        local channel. Before starting, sign in directly at the private Space in
        another tab and open Connectivity. You have one minute to complete approval.
      </p>
      {#if enrollmentError}
        <p class="error" role="alert">{enrollmentError}</p>
      {/if}

      <label class="field">
        <span>Credential ID (not the fingerprint)</span>
        <input
          type="text"
          bind:value={credentialId}
          disabled={enrollmentBusy || status.stale || challenge !== null}
        />
      </label>
      <label class="field">
        <span>Remote origin</span>
        <input
          type="text"
          bind:value={origin}
          disabled={enrollmentBusy || status.stale || challenge !== null}
        />
      </label>
      <label class="field">
        <span>Remote RP ID</span>
        <input
          type="text"
          bind:value={rpId}
          disabled={enrollmentBusy || status.stale || challenge !== null}
        />
      </label>

      <div class="row">
        <button
          type="button"
          disabled={authorizationDisabled || !credentialId || !origin || !rpId}
          onclick={() => void startEnrollment()}
        >
          {enrollmentBusy ? "Working…" : challenge ? "Start a new challenge" : "Start authorization"}
        </button>
        {#if challenge}
          <button type="button" disabled={enrollmentBusy} onclick={clearChallenge}>
            Discard challenge
          </button>
        {/if}
      </div>

      {#if challenge !== null}
        <section class="subpanel" aria-label="Pending challenge">
          <h4>Pending challenge</h4>
          <dl class="status-list">
            <dt>Credential ID</dt>
            <dd class="mono">{challenge.credentialId}</dd>
            <dt>Credential fingerprint (SHA-256)</dt>
            <dd class="mono">{challenge.fingerprint}</dd>
            <dt>Challenge ID</dt>
            <dd class="mono">{challenge.challenge_id}</dd>
            <dt>Challenge</dt>
            <dd class="mono">{challenge.challenge_b64}</dd>
            <dt>Origin</dt>
            <dd>{challenge.origin}</dd>
            <dt>RP ID</dt>
            <dd>{challenge.rp_id}</dd>
            <dt>Expires</dt>
            <dd>{formatUtcTimestamp(challenge.expires_utc_ms)}</dd>
          </dl>
          {#if challenge.origin !== window.location.origin}
            <p>
              This local page cannot use a Space-bound passkey. Open
              <strong>{challenge.origin}</strong> directly in the address bar of a
              separate tab. In Connectivity → Space passkey, paste the approval
              request, use the remote passkey and copy the signed response back here.
              Never transfer your console code or local credentials.
            </p>
            <label class="field">
              <span>Approval request for the Space</span>
              <textarea readonly rows="4" value={formatApprovalRequest(challenge)}
                onfocus={(event) => event.currentTarget.select()}></textarea>
            </label>
            <label class="field">
              <span>Signed response from the Space</span>
              <textarea rows="5" spellcheck="false" autocomplete="off" maxlength="16384"
                bind:value={assertionText} disabled={enrollmentBusy || status.stale}></textarea>
            </label>
          {/if}
          <label class="inline-field">
            <input type="checkbox" bind:checked={fingerprintConfirmed} disabled={enrollmentBusy || status.stale} />
            I checked this credential fingerprint against the trusted local record
            and approve the configured remote targets.
          </label>
          <div class="row">
            <button
              type="button"
              disabled={authorizationDisabled || !fingerprintConfirmed ||
                (challenge.origin !== window.location.origin && !assertionText.trim())}
              onclick={() => void finishEnrollment()}
            >
              {enrollmentBusy ? "Verifying…" : challenge.origin === window.location.origin
                ? "Use Space passkey and grant access" : "Verify response and grant access"}
            </button>
          </div>
        </section>
      {/if}

      {#if grantDisplay !== null}
        <section class="subpanel" aria-label="Issued grant">
          <h4>Issued grant</h4>
          <dl class="status-list">
            <dt>Credential ID</dt>
            <dd class="mono">{grantDisplay.credentialId}</dd>
            <dt>Credential fingerprint (SHA-256)</dt>
            <dd class="mono">{grantDisplay.fingerprint}</dd>
            <dt>Grant ID</dt>
            <dd class="mono">{grantDisplay.grantId}</dd>
            <dt>Expiry</dt>
            <dd>{grantDisplay.expiryLabel}</dd>
          </dl>
        </section>
      {/if}
    </section>
  {/if}

  <section class="panel" aria-label="Live stream">
    <h3>Live stream</h3>
    <dl class="status-list">
      <dt>Stream phase</dt>
      <dd>{status.phase}</dd>
      <dt>Snapshot freshness</dt>
      <dd>{status.stale ? "Stale — view-only" : "Live"}</dd>
      <dt>Epoch</dt>
      <dd class="mono">{status.epoch.length > 0 ? status.epoch : "—"}</dd>
      <dt>Revision</dt>
      <dd class="mono">{status.revision}</dd>
      <dt>Last successful snapshot</dt>
      <dd>{lastSync}</dd>
    </dl>
    {#if status.lastError}
      <p class="error" role="alert">{status.lastError}</p>
    {/if}
  </section>
</div>

<style>
  .field {
    display: grid;
    gap: 0.25rem;
    margin-bottom: 0.75rem;
  }

  .mono {
    overflow-wrap: anywhere;
  }

  .section-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 0.5rem;
  }

  .subpanel {
    margin-top: 0.75rem;
    padding: 0.65rem;
    border: 1px solid #d3dae3;
    border-radius: 0.35rem;
  }

  .remote-target-list {
    list-style: none;
    padding: 0;
    margin: 0.5rem 0;
    display: grid;
    gap: 0.5rem;
  }

  .remote-target-list li {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.45rem;
    padding: 0.45rem;
    border: 1px solid #d3dae3;
    border-radius: 0.35rem;
  }

  .remote-target-card label {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.45rem;
  }

  .inline-field {
    display: flex;
    align-items: center;
    gap: 0.4rem;
  }
</style>