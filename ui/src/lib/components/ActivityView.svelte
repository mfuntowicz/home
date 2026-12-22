<script lang="ts">
  import type { HomeClient } from "$lib/api";
  import { formatApiValue } from "$lib/capabilities";
  import { formatUtcTimestamp } from "$lib/dashboard";
  import type {
    Descriptor,
    HistoryResponse,
    HistoryRow,
  } from "$lib/types";

  interface Props {
    client: HomeClient;
    descriptors: Descriptor[];
  }

  let { client, descriptors }: Props = $props();

  function toLocalInput(date: Date): string {
    const pad = (value: number) => String(value).padStart(2, "0");
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
  }

  const now = new Date();
  let capability = $state("");
  let resolution = $state("1m");
  let startLocal = $state(toLocalInput(new Date(now.getTime() - 60 * 60 * 1000)));
  let endLocal = $state(toLocalInput(now));
  let rows = $state<HistoryRow[]>([]);
  let cursor = $state<string | null>(null);
  let loading = $state(false);
  let error = $state<string | null>(null);
  let queriedCapability = $state("");
  let queriedResolution = $state("1m");

  let initialized = false;
  $effect(() => {
    if (!initialized && capability.length === 0 && descriptors.length > 0) {
      const first = descriptors[0];
      if (first) {
        initialized = true;
        capability = first.target;
        void load();
      }
    }
  });

  let queriedDescriptor = $derived(
    descriptors.find((descriptor) => descriptor.target === queriedCapability),
  );

  function buildQuery(nextCursor?: string) {
    const start = new Date(startLocal).getTime();
    const end = new Date(endLocal).getTime();
    if (!Number.isFinite(start) || !Number.isFinite(end) || start < 0) {
      throw new Error("Enter valid start and end times.");
    }
    if (end < start) {
      throw new Error("End time must not be before start time.");
    }
    if (capability.length === 0) {
      throw new Error("Select a capability.");
    }
    return {
      capability,
      start_utc_ms: Math.trunc(start),
      end_utc_ms: Math.trunc(end),
      resolution,
      ...(nextCursor !== undefined ? { cursor: nextCursor } : {}),
    };
  }

  async function load(nextCursor?: string): Promise<void> {
    loading = true;
    error = null;
    try {
      const query = buildQuery(nextCursor);
      const response: HistoryResponse = await client.getHistory(query);
      rows = response.rows;
      cursor = response.cursor;
      queriedCapability = response.capability;
      queriedResolution = response.resolution;
    } catch (cause) {
      error = cause instanceof Error ? cause.message : "Failed to load history.";
    } finally {
      loading = false;
    }
  }

  function formatRowValue(row: HistoryRow): string {
    const descriptor = descriptors.find(
      (candidate) => candidate.target === queriedCapability,
    );
    if (descriptor) {
      return formatApiValue(descriptor, row.value);
    }
    if (row.value === null) {
      return "—";
    }
    if (Array.isArray(row.value)) {
      return `rgb(${row.value[0]}, ${row.value[1]}, ${row.value[2]})`;
    }
    return String(row.value);
  }
</script>

<div class="view">
  <header class="view-head">
    <h2>Activity and history</h2>
  </header>

  <form
    class="history-form"
    onsubmit={(event) => {
      event.preventDefault();
      void load();
    }}
  >
    <label class="field">
      <span>Capability</span>
      <select bind:value={capability} disabled={loading}>
        {#if descriptors.length === 0}
          <option value="">No capabilities available</option>
        {/if}
        {#each descriptors as descriptor (descriptor.target)}
          <option value={descriptor.target}>
            {descriptor.target} ({descriptor.kind})
          </option>
        {/each}
      </select>
    </label>
    <label class="field">
      <span>Start</span>
      <input type="datetime-local" bind:value={startLocal} disabled={loading} />
    </label>
    <label class="field">
      <span>End</span>
      <input type="datetime-local" bind:value={endLocal} disabled={loading} />
    </label>
    <label class="field">
      <span>Resolution</span>
      <select bind:value={resolution} disabled={loading}>
        <option value="1m">1 minute</option>
        <option value="5m">5 minutes</option>
        <option value="1h">1 hour</option>
      </select>
    </label>
    <button type="submit" disabled={loading || capability.length === 0}>
      {loading ? "Loading…" : "Load history"}
    </button>
  </form>

  {#if error}
    <p class="error" role="alert">{error}</p>
  {/if}

  {#if cursor !== null}
    <div class="row">
      <button
        type="button"
        disabled={loading}
        onclick={() => {
          if (cursor !== null) {
            void load(cursor);
          }
        }}
      >
        Next page
      </button>
    </div>
  {/if}

  {#if rows.length === 0}
    <p class="hint">No history rows loaded.</p>
  {:else}
    <p class="meta">
      Capability: <span class="mono">{queriedCapability}</span>
      · Resolution: {queriedResolution}
      · Rows: {rows.length}
    </p>
    <table class="history-table">
      <thead>
        <tr>
          <th scope="col">Time (UTC)</th>
          <th scope="col">Value</th>
          <th scope="col">Quality</th>
        </tr>
      </thead>
      <tbody>
        {#each rows as row, index (row.ts_utc_ms + ":" + index)}
          <tr>
            <td>{formatUtcTimestamp(row.ts_utc_ms)}</td>
            <td>
              {queriedDescriptor
                ? formatApiValue(queriedDescriptor, row.value)
                : formatRowValue(row)}
            </td>
            <td>{row.quality}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
</div>
