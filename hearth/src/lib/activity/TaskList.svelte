<script>
  import {tick} from 'svelte'
  import {ListChecks, Plus, X} from '@lucide/svelte'

  let {tasks = [], onAddTask, onToggleTask} = $props()
  let adding = $state(false)
  let draft = $state('')
  let toggle = $state(null)
  let input = $state(null)
  let rejected = $state(false)
  const remaining = $derived(tasks.filter(task => !task.done).length)

  async function showForm() {
    adding = !adding
    rejected = false
    await tick()
    if (adding) input?.focus()
  }

  function addTask(event) {
    event.preventDefault()
    const text = draft.trim()
    // Rejection retains the draft and leaves the form open.
    if (!text || text.length > 70) return
    const accepted = onAddTask?.(text)
    if (accepted === false) {
      rejected = true
      return
    }
    draft = ''
    adding = false
    toggle?.focus()
  }
</script>

<section aria-label="Tasks">
  <div class="row">
    <h2><ListChecks /> To do <small>{remaining}</small></h2>
    <button class="mini" aria-label={adding ? 'Close task form' : 'Add task'} aria-expanded={adding} bind:this={toggle} onclick={showForm}>
      {#if adding}<X />{:else}<Plus />{/if}
    </button>
  </div>
  {#if adding}
    <form onsubmit={addTask}>
      <input type="text" aria-label="New task" placeholder="New task" maxlength="70" bind:this={input} bind:value={draft} oninput={() => rejected = false} />
      <button disabled={!draft.trim()}>Add</button>
    </form>
    {#if rejected}<small role="alert">Task was not saved. Check the text and try again.</small>{/if}
  {/if}
  {#each tasks as task (task.id)}
    <label class="task">
      <input type="checkbox" checked={task.done} onchange={() => onToggleTask?.(task.id)} />
      <span>{task.text}</span>
    </label>
  {/each}
</section>
