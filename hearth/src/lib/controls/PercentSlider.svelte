<script>
  import {onDestroy} from 'svelte'

  let {label, actual, disabled = false, min = 0, max = 100, onCommit} = $props()
  let draft = $state(null)
  const shown = $derived(draft ?? actual)
  let keyboard = false
  let settle

  function cancel() {
    clearTimeout(settle)
    keyboard = false
    draft = null
  }

  function commit() {
    const value = draft
    cancel()
    if (!disabled && value !== null && value !== actual) onCommit?.(value)
  }

  function input(event) {
    draft = event.currentTarget.valueAsNumber
    if (!keyboard) return
    clearTimeout(settle)
    settle = setTimeout(commit, 250)
  }

  onDestroy(() => clearTimeout(settle))
</script>

<input
  aria-label={label}
  type="range"
  {min}
  {max}
  {disabled}
  value={shown}
  onkeydown={event => {
    if (['ArrowLeft','ArrowRight','ArrowUp','ArrowDown','Home','End','PageUp','PageDown'].includes(event.key)) keyboard = true
  }}
  onpointerdown={cancel}
  onpointercancel={cancel}
  oninput={input}
  onchange={() => { if (!keyboard) commit() }}
  onblur={commit}
/>
<b>{shown}%</b>
