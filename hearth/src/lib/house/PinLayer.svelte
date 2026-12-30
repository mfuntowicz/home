<script>
  import ZonePin from './ZonePin.svelte'
  import {gridPinView, layoutZonePins, pinView} from '../domain/viewModel.js'

  let {domain, ui, modelWidth = 340, hasGrid = false, gridWatts = null, onActivate, onInspect} = $props()
  const zones = $derived(domain.zones)
  const level = $derived(ui.levelId)
  const pose = $derived(ui.camera)
  const positions = $derived(layoutZonePins(zones, level, pose, modelWidth, {hasGrid}))
  const gridPin = $derived(gridPinView(hasGrid, gridWatts))
</script>

<div class="pinLayer" role="group" aria-label="Room pins">
  {#each positions as position (position.id)}
    {#if position.kind === 'grid' && gridPin}
      <ZonePin pin={gridPin} style={position.style} onActivate={() => onInspect?.('outside.solar')} />
    {:else}
      <ZonePin pin={pinView(domain,ui,position.id)} style={position.style} {onActivate} />
    {/if}
  {/each}
</div>

<style>
  .pinLayer{position:absolute;inset:0;pointer-events:none}
  .pinLayer :global(.pin){pointer-events:auto}
</style>
