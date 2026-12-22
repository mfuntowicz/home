<script lang="ts">
  import Control from "./Control.svelte";
  import type { DeviceView } from "$lib/capabilities";
  import type { ApiValue, HistoryResponse } from "$lib/types";

  interface Props {
    device: DeviceView;
    historyEnabled: boolean;
    onCommand: (target: string, value: ApiValue) => void | Promise<void>;
    onCheckStatus: (commandId: string) => void | Promise<void>;
    onLoadHistory: (capability: string) => Promise<HistoryResponse>;
  }

  let {
    device,
    historyEnabled,
    onCommand,
    onCheckStatus,
    onLoadHistory,
  }: Props = $props();
</script>

<article
  class={device.available ? "device-card" : "device-card unavailable"}
>
  <header class="device-head">
    <h3>{device.name}</h3>
    <span class={device.available ? "badge ok" : "badge off"}>
      {device.available ? "Available" : "Unavailable"}
    </span>
  </header>
  <p class="meta">
    Current device ID: <span class="mono">{device.id}</span>
    · Last observation: {device.lastObservedLabel ?? "never"}
  </p>
  {#if device.viewOnly && device.viewOnlyReason}
    <p class="view-only-banner" role="status">{device.viewOnlyReason}</p>
  {/if}
  {#if device.cards.length === 0}
    <p class="hint">No capabilities reported for this device.</p>
  {/if}
  <div class="cards">
    {#each device.cards as card (card.id)}
      <section
        class={card.climate ? "capability-card climate" : "capability-card"}
        data-climate={card.climate}
      >
        <h4>{card.title}</h4>
        {#each card.controls as control (control.target)}
          <Control
            {control}
            {historyEnabled}
            {onCommand}
            {onCheckStatus}
            {onLoadHistory}
          />
        {/each}
      </section>
    {/each}
  </div>
</article>
