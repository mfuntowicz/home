<script lang="ts">
  import type { ControlView } from "$lib/capabilities";
  import type { ApiValue, HistoryResponse, HistoryRow } from "$lib/types";

  interface Props {
    control: ControlView;
    historyEnabled: boolean;
    onCommand: (target: string, value: ApiValue) => void | Promise<void>;
    onCheckStatus: (commandId: string) => void | Promise<void>;
    onLoadHistory: (capability: string) => Promise<HistoryResponse>;
  }

  let {
    control,
    historyEnabled,
    onCommand,
    onCheckStatus,
    onLoadHistory,
  }: Props = $props();

  let numericDraft = $state("");
  let rgbDraft = $state({ red: "0", green: "0", blue: "0" });
  let localError = $state<string | null>(null);
  let historyRows = $state<HistoryRow[] | null>(null);
  let historyLoading = $state(false);
  let historyError = $state<string | null>(null);

  $effect(() => {
    numericDraft =
      typeof control.value === "number" ? String(control.value) : "";
  });

  $effect(() => {
    const value = control.value;
    if (Array.isArray(value) && value.length === 3) {
      rgbDraft = {
        red: String(value[0]),
        green: String(value[1]),
        blue: String(value[2]),
      };
    }
  });

  let enumOptions = $derived.by(() => {
    const options = [...(control.enumValues ?? [])];
    if (
      typeof control.value === "string" &&
      control.value.length > 0 &&
      !options.includes(control.value)
    ) {
      options.unshift(control.value);
    }
    return options;
  });

  let currentString = $derived(
    typeof control.value === "string" ? control.value : "",
  );

  let chart = $derived.by(() => {
    const rows = historyRows;
    if (rows === null) {
      return null;
    }
    const numeric = rows.filter(
      (row): row is HistoryRow & { value: number } =>
        typeof row.value === "number",
    );
    if (numeric.length === 0) {
      return { points: "", min: 0, max: 0, count: 0 };
    }
    const values = numeric.map((row) => row.value);
    const min = Math.min(...values);
    const max = Math.max(...values);
    const span = max === min ? 1 : max - min;
    const points = numeric
      .map((row, index) => {
        const x =
          numeric.length === 1 ? 100 : (index / (numeric.length - 1)) * 200;
        const y = 55 - ((row.value - min) / span) * 50;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");
    return { points, min, max, count: numeric.length };
  });

  function submitNumeric(): void {
    const parsed = Number(numericDraft);
    if (!Number.isSafeInteger(parsed)) {
      localError = "Enter a whole number.";
      return;
    }
    if (control.min !== undefined && parsed < control.min) {
      localError = `Value must be at least ${control.min}.`;
      return;
    }
    if (control.max !== undefined && parsed > control.max) {
      localError = `Value must be at most ${control.max}.`;
      return;
    }
    localError = null;
    void onCommand(control.target, parsed);
  }

  function submitRgb(): void {
    const red = Number(rgbDraft.red);
    const green = Number(rgbDraft.green);
    const blue = Number(rgbDraft.blue);
    const valid = [red, green, blue].every(
      (component) =>
        Number.isSafeInteger(component) && component >= 0 && component <= 255,
    );
    if (!valid) {
      localError = "RGB values must be integers from 0 to 255.";
      return;
    }
    localError = null;
    const color: [number, number, number] = [red, green, blue];
    void onCommand(control.target, color);
  }

  function checkStatus(commandId: string | null): void {
    if (commandId !== null) {
      void onCheckStatus(commandId);
    }
  }

  async function loadChart(): Promise<void> {
    historyLoading = true;
    historyError = null;
    try {
      const response = await onLoadHistory(control.target);
      historyRows = response.rows;
    } catch (error) {
      historyError =
        error instanceof Error ? error.message : "Failed to load history.";
    } finally {
      historyLoading = false;
    }
  }
</script>

<div
  class={!control.enabled && control.access !== "read"
    ? "control view-only"
    : "control"}
>
  <div class="control-head">
    <span class="control-label">{control.label}</span>
    <span class="control-value">{control.displayValue}</span>
  </div>

  {#if control.control === "switch"}
    <button
      type="button"
      class="switch"
      role="switch"
      aria-checked={control.value === true}
      aria-label={control.label}
      disabled={!control.enabled}
      onclick={() => void onCommand(control.target, !(control.value === true))}
    >
      {control.value === true ? "On" : "Off"}
    </button>
  {:else if control.control === "slider"}
    <input
      type="range"
      aria-label={control.label}
      min={control.min ?? 0}
      max={control.max ?? 100}
      step={control.step ?? 1}
      value={typeof control.value === "number"
        ? control.value
        : (control.min ?? 0)}
      disabled={!control.enabled}
      onchange={(event) =>
        void onCommand(control.target, Number(event.currentTarget.value))}
    />
  {:else if control.control === "numeric"}
    <div class="numeric-row">
      <input
        type="number"
        aria-label={control.label}
        min={control.min}
        max={control.max}
        step={control.step ?? 1}
        bind:value={numericDraft}
        disabled={!control.enabled}
      />
      <button type="button" disabled={!control.enabled} onclick={submitNumeric}>
        Set
      </button>
    </div>
  {:else if control.control === "selector"}
    <select
      aria-label={control.label}
      value={currentString}
      disabled={!control.enabled}
      onchange={(event) =>
        void onCommand(control.target, event.currentTarget.value)}
    >
      {#if currentString.length === 0}
        <option value="" disabled>No observation</option>
      {/if}
      {#each enumOptions as option (option)}
        <option value={option}>{option}</option>
      {/each}
    </select>
  {:else if control.control === "rgb"}
    <div class="rgb-row">
      {#if control.safeColor !== null}
        <span
          class="swatch"
          style={`background-color: ${control.safeColor}`}
          aria-hidden="true"
        ></span>
      {/if}
      <input
        type="number"
        aria-label={`${control.label} red`}
        min="0"
        max="255"
        step="1"
        bind:value={rgbDraft.red}
        disabled={!control.enabled}
      />
      <input
        type="number"
        aria-label={`${control.label} green`}
        min="0"
        max="255"
        step="1"
        bind:value={rgbDraft.green}
        disabled={!control.enabled}
      />
      <input
        type="number"
        aria-label={`${control.label} blue`}
        min="0"
        max="255"
        step="1"
        bind:value={rgbDraft.blue}
        disabled={!control.enabled}
      />
      <button type="button" disabled={!control.enabled} onclick={submitRgb}>
        Set color
      </button>
    </div>
  {:else if control.control === "button"}
    {#if control.enumValues && control.enumValues.length > 0}
      <div class="action-row">
        {#each control.enumValues as option (option)}
          <button
            type="button"
            disabled={!control.enabled}
            onclick={() => void onCommand(control.target, option)}
          >
            {option}
          </button>
        {/each}
      </div>
    {:else}
      <button
        type="button"
        disabled={!control.enabled}
        onclick={() => void onCommand(control.target, null)}
      >
        {control.buttonLabel}
      </button>
    {/if}
  {:else if control.control === "chart"}
    {#if historyEnabled}
      <div class="chart-block">
        <button
          type="button"
          onclick={() => void loadChart()}
          disabled={historyLoading}
        >
          {historyLoading ? "Loading history…" : "Show history"}
        </button>
        {#if historyError}
          <p class="error">{historyError}</p>
        {/if}
        {#if chart !== null}
          {#if chart.count > 0}
            <svg
              class="chart"
              viewBox="0 0 200 60"
              role="img"
              aria-label={`${control.label} history chart`}
            >
              <polyline
                points={chart.points}
                fill="none"
                stroke="currentColor"
                stroke-width="2"
              />
            </svg>
            <p class="hint">
              {chart.count} points, min {chart.min}, max {chart.max}
            </p>
          {:else}
            <p class="hint">No numeric history rows.</p>
          {/if}
        {/if}
      </div>
    {:else}
      <span class="read-only-text">{control.displayValue}</span>
    {/if}
  {:else}
    <span class="read-only-text">{control.displayValue}</span>
  {/if}

  {#if control.desiredDisplay !== null && control.pending}
    <p class="desired">Requested: {control.desiredDisplay}</p>
  {/if}

  {#if localError}
    <p class="error">{localError}</p>
  {/if}

  {#if control.pending}
    <div class="pending tone-{control.pending.tone}" role="status">
      <span>{control.pending.label}</span>
      {#if control.pending.requiresStatusCheck && control.statusCommandId}
        <button
          type="button"
          onclick={() => checkStatus(control.statusCommandId)}
        >
          Check status
        </button>
      {/if}
    </div>
  {/if}

  {#if !control.enabled && control.disabledReason && control.access !== "read"}
    <p class="hint">{control.disabledReason}</p>
  {/if}

  <p class="observed">
    Last observation: {control.observedLabel ?? "never"}
    {#if control.quality}· quality {control.quality}{/if}
  </p>
</div>
