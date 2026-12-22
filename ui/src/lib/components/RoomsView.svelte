<script lang="ts">
  import DeviceCard from "./DeviceCard.svelte";
  import type { DeviceView } from "$lib/capabilities";
  import type { Area, ApiValue, HistoryResponse } from "$lib/types";

  interface Props {
    deviceViews: DeviceView[];
    areas: Area[];
    historyEnabled: boolean;
    onCommand: (target: string, value: ApiValue) => void | Promise<void>;
    onCheckStatus: (commandId: string) => void | Promise<void>;
    onLoadHistory: (capability: string) => Promise<HistoryResponse>;
  }

  let {
    deviceViews,
    areas,
    historyEnabled,
    onCommand,
    onCheckStatus,
    onLoadHistory,
  }: Props = $props();

  let groups = $derived.by(() => {
    const known = new Set(areas.map((area) => area.id));
    const result = areas.map((area) => ({
      id: area.id,
      name: area.name,
      devices: deviceViews.filter((device) => device.areaId === area.id),
    }));
    const unassigned = deviceViews.filter(
      (device) => device.areaId === null || !known.has(device.areaId),
    );
    if (unassigned.length > 0) {
      result.push({
        id: "__unassigned",
        name: "Unassigned",
        devices: unassigned,
      });
    }
    return result;
  });
</script>

{#if deviceViews.length === 0}
  <p class="empty">No devices are present in the current projection.</p>
{:else}
  {#each groups as group (group.id)}
    <section class="room" aria-label={group.name}>
      <h2>{group.name}</h2>
      {#if group.devices.length === 0}
        <p class="hint">No devices in this room.</p>
      {:else}
        <div class="device-grid">
          {#each group.devices as device (device.id)}
            <DeviceCard
              {device}
              {historyEnabled}
              {onCommand}
              {onCheckStatus}
              {onLoadHistory}
            />
          {/each}
        </div>
      {/if}
    </section>
  {/each}
{/if}
