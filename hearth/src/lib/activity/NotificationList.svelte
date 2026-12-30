<script>
  import {Bell, X} from '@lucide/svelte'
  import LiveActivity from './LiveActivity.svelte'
  let {notices = [], view = null, connection, onDismiss} = $props()
  let section = $state(null)

  function dismiss(id, index) {
    const buttons = section ? Array.from(section.querySelectorAll('button')) : []
    const next = buttons[index + 1] ?? buttons[index - 1] ?? section?.querySelector('h2')
    next?.focus()
    onDismiss?.(id)
  }
</script>

<section aria-label="Notifications" bind:this={section}>
  <h2 tabindex="-1"><Bell /> Notifications <small>{notices.length + (view?.activity.length ?? 0)}</small></h2>
  {#each notices.slice(0, 2) as notice, index (notice.id)}
    <div class="notice">
      <span>{notice.text}</span>
      <button aria-label={'Dismiss ' + notice.text} onclick={() => dismiss(notice.id,index)}><X /></button>
    </div>
  {:else}
    {#if !view}<div class="notice"><small>You’re all caught up</small></div>{/if}
  {/each}
  {#if view}<LiveActivity {view} {connection} />{/if}
</section>
