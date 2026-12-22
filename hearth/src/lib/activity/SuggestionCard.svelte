<script>
  import {BrainCircuit} from '@lucide/svelte'
  import {tick} from 'svelte'
  let {suggestion = null, disabled = false, source = 'Demo', onApply, onDismiss} = $props()
  let heading = $state(null)

  async function advance(action) {
    await action?.()
    await tick()
    if (!suggestion) heading?.focus()
  }
</script>

<div class="tip">
  <h2 tabindex="-1" bind:this={heading}><BrainCircuit /> AI suggestion <small>{source}</small></h2>
  {#if suggestion}
    <p>{suggestion.text}</p>
    <div>
      <button class="apply" {disabled} onclick={() => advance(onApply)}>{suggestion.actionLabel}</button>
      <button onclick={() => advance(onDismiss)}>Dismiss</button>
    </div>
  {:else}
    <p>No more suggestions today.</p>
  {/if}
</div>
