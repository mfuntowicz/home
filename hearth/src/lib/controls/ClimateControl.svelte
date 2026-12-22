<script>
  import {Flame, Snowflake, Minus, Plus} from '@lucide/svelte'
  let {
    mode = 'off',
    targetC = 19,
    measuredC = null,
    minC = 14,
    maxC = 26,
    stepC = 0.5,
    lockout = false,
    disabled = false,
    supported,
    onSetMode,
    onAdjustTarget
  } = $props()
  const modes = [{id: 'off', label: 'Off'}, {id: 'heat', label: 'Heat'}, {id: 'cool', label: 'Cool'}]
</script>

<div class="row climate" title={measuredC === null ? 'Measured temperature unavailable' : 'Measured ' + measuredC + '°C'}>
  <div class="modes" role="group" aria-label="Climate mode">
    {#each modes as item (item.id)}
      <button
        aria-pressed={mode === item.id}
        disabled={disabled || !supported.includes(item.id) || (lockout && item.id !== 'off')}
        onclick={() => onSetMode?.(item.id)}
      >
        {#if item.id === 'heat'}<Flame />{:else if item.id === 'cool'}<Snowflake />{/if}{item.label}
      </button>
    {/each}
  </div>
  <div class="step">
    <button aria-label="Lower target" disabled={disabled || lockout || targetC <= minC} onclick={() => onAdjustTarget?.(-stepC)}><Minus /></button>
    <strong>{targetC}°C</strong>
    <button aria-label="Raise target" disabled={disabled || lockout || targetC >= maxC} onclick={() => onAdjustTarget?.(stepC)}><Plus /></button>
  </div>
</div>
