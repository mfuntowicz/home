<script>
  import {Bell, X} from '@lucide/svelte'
  import LiveActivity from './LiveActivity.svelte'
  let {notices = [], view = null, connection, onDismiss, onNetwork} = $props()
  const activity = $derived(view !== null || (onNetwork && connection !== 'Demo'))
  const household = $derived(activity ? notices.filter(item => item.id !== 'notice.live') : notices)
  let section = $state(null)

  function dismiss(id, index) {
    const buttons = section.querySelectorAll('.notice button')
    const next = buttons[index + 1] ?? buttons[index - 1] ?? section?.querySelector('h2')
    next?.focus()
    onDismiss?.(id)
  }
</script>

<section aria-label="Notifications" bind:this={section}>
  <h2 tabindex="-1"><Bell /> Notifications {#if !activity || household.length}<small>{household.length}</small>{/if}</h2>
  {#each household.slice(0, 2) as notice, index (notice.id)}
    <div class="notice">
      <span>{notice.text}</span>
      <button aria-label={'Dismiss ' + notice.text} onclick={() => dismiss(notice.id,index)}><X /></button>
    </div>
  {:else}
    {#if !activity}<div class="notice"><small>You’re all caught up</small></div>{/if}
  {/each}
  {#if activity}<LiveActivity compact {view} {connection} {onNetwork} />{/if}
</section>
