<script>
  import {Lightbulb} from '@lucide/svelte'
  import PercentSlider from './PercentSlider.svelte'
  let {brightnessPct, disabled, bounds, onCommit} = $props()
</script>

<div class="lighting">
  <button class="light" {disabled} aria-label="Toggle light" aria-pressed={brightnessPct > 0} onclick={() => onCommit?.(brightnessPct > 0 ? 0 : 100)}>
    <Lightbulb />{brightnessPct ? 'On' : 'Off'}
  </button>
  <PercentSlider label="Brightness" actual={brightnessPct} min={bounds.min} max={bounds.max} {disabled} {onCommit} />
</div>
