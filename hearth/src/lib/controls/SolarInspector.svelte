<script>
  import {Lightbulb} from '@lucide/svelte'
  import {brightnessForZone, entitiesForZone} from '../domain/viewModel.js'
  import {commandBlock} from '../domain/gateway.js'

  let {domain, gridWatts = null, onToggleLight} = $props()
  const outdoorLights = ['outside.garden', 'outside.porch']
</script>

<div class="row solar" role="group" aria-label="Solar generation and outdoor lights">
  {#if gridWatts === null}
    <span>Grid flow unavailable</span>
  {:else if gridWatts === 0}
    <span>Grid balanced · 0 W</span>
  {:else}
    <span>{gridWatts > 0 ? 'Grid import' : 'Grid export'} · {Math.abs(gridWatts)} W</span>
  {/if}
  {#each outdoorLights as outdoorZoneId (outdoorZoneId)}
    <button
      class="light"
      disabled={Boolean(commandBlock(domain,entitiesForZone(domain,outdoorZoneId).light,'light.set'))}
      aria-pressed={brightnessForZone(domain, outdoorZoneId) > 0}
      onclick={() => onToggleLight?.(outdoorZoneId)}
    >
      <Lightbulb />{domain.zones[outdoorZoneId]?.displayName ?? outdoorZoneId}
    </button>
  {/each}
</div>
