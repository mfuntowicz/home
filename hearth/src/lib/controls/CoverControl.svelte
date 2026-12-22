<script>
  import {Blinds} from '@lucide/svelte'
  import PercentSlider from './PercentSlider.svelte'
  let {percentOpen, disabled, bounds, moving = false, supportsStop = false, onCommit, onStop} = $props()
</script>

<div class="lighting">
  <Blinds /> Blinds
  <PercentSlider label="Blinds percent open" actual={percentOpen} min={bounds.min} max={bounds.max} {disabled} {onCommit} />
  {#if moving && supportsStop}<button {disabled} aria-label="Stop blind" onclick={() => onStop?.()}>Stop</button>{/if}
</div>
