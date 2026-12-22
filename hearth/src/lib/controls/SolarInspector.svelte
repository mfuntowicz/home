<script>
  import {Lightbulb} from '@lucide/svelte'
  import {brightnessForZone, entitiesForZone, solarForZone} from '../domain/viewModel.js'
  import {commandBlock} from '../domain/gateway.js'

  let {domain, zoneId = 'outside.solar', currentWatts = 0, onToggleLight} = $props()
  const solar = $derived(solarForZone(domain, zoneId))
  const difference = $derived(currentWatts - solar.watts)
  const outdoorLights = ['outside.garden', 'outside.porch']
</script>

<div class="row solar" role="group" aria-label="Solar generation and outdoor lights">
  {#if solar.watts === null}
    <span>Grid difference unavailable</span>
  {:else}
    <span>{difference > 0 ? 'Grid import' : 'Grid export'} · {Math.abs(difference)} W</span>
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
