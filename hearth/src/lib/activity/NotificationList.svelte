<script>
  import {tick} from 'svelte'
  import {Bell, X} from '@lucide/svelte'
  let {notices = [], onDismiss} = $props()
  let section = $state(null)

  async function dismiss(id, index) {
    onDismiss?.(id)
    await tick()
    const buttons = section?.querySelectorAll('button')
    const next = buttons?.[index] ?? buttons?.[0] ?? section?.querySelector('h2')
    next?.focus()
  }
</script>

<section aria-label="Notifications" bind:this={section}>
  <h2 tabindex="-1"><Bell /> Notifications <small>{notices.length}</small></h2>
  {#each notices.slice(0, 2) as notice, index (notice.id)}
    <div class="notice">
      <span>{notice.text}</span>
      <button aria-label={'Dismiss ' + notice.text} onclick={() => dismiss(notice.id,index)}><X /></button>
    </div>
  {:else}
    <div class="notice"><small>You’re all caught up</small></div>
  {/each}
</section>
