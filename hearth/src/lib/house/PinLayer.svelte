<script>
  import ZonePin from './ZonePin.svelte'
  import {layoutZonePins, pinView} from '../domain/viewModel.js'

  let {domain, ui, modelWidth = 340, onActivate} = $props()
  const zones = $derived(domain.zones)
  const level = $derived(ui.levelId)
  const pose = $derived(ui.camera)
  const positions = $derived(layoutZonePins(zones, level, pose, modelWidth))
</script>

<div class="pinLayer" role="group" aria-label="Room pins">
  {#each positions as position (position.id)}
    <ZonePin pin={pinView(domain,ui,position.id)} style={position.style} {onActivate} />
  {/each}
</div>

<style>
  .pinLayer{position:absolute;inset:0;pointer-events:none}
  .pinLayer :global(.pin){pointer-events:auto}
</style>
