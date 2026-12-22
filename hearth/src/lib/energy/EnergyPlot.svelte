<script>
  import {flowValue, kWh} from '../domain/viewModel.js'

  let {intervals = [], selectedStartUtc = '', onSelect} = $props()
  let group = $state(null)
  const unitWh = 1500
  const toPct = value => 100 * value / (3 * unitWh) + '%'
  const selectedIndex = $derived(Math.max(0, intervals.findIndex(interval => interval.startUtc === selectedStartUtc)))

  function barLabel(interval) {
    return interval.startLabel + ' · Import ' + kWh(interval.importWh) + ', solar ' + kWh(interval.solarWh)
      + ', export ' + flowValue(interval.exportWh, true) + ' kWh' + (interval.complete ? '' : ' · Partial')
  }

  function moveFocus(event, index) {
    let next = index
    if (event.key === 'ArrowLeft') next = Math.max(0, index - 1)
    else if (event.key === 'ArrowRight') next = Math.min(intervals.length - 1, index + 1)
    else if (event.key === 'Home') next = 0
    else if (event.key === 'End') next = intervals.length - 1
    else return
    event.preventDefault()
    const interval = intervals[next]
    if (!interval) return
    onSelect?.(interval.startUtc)
    group?.querySelectorAll('button')[next]?.focus()
  }
</script>

<div class="plot">
  <div class="axis" aria-hidden="true"><span>3</span><span>1.5</span><span>0</span><span>−1.5</span></div>
  <div class="bins" style:--intervals={Math.max(1,intervals.length)} bind:this={group} role="group" aria-label="Hourly energy intervals">
    {#each intervals as interval, index (interval.startUtc)}
      <button
        aria-pressed={interval.startUtc === selectedStartUtc}
        aria-label={barLabel(interval)}
        tabindex={index === selectedIndex ? 0 : -1}
        onclick={() => onSelect?.(interval.startUtc)}
        onkeydown={event => moveFocus(event, index)}
      >
        <span class="c0" style={'height:' + toPct(interval.stack[0])}></span>
        <span class="c1" style={'bottom:' + toPct(unitWh + interval.stack[0]) + ';height:' + toPct(interval.stack[1] - interval.stack[0])}></span>
        <span class="c2" style={'height:' + toPct(-interval.stack[2])}></span>
      </button>
    {/each}
  </div>
</div>
<div class="ticks" aria-hidden="true">{#each ['00', '04', '08', '12', '16'] as tick (tick)}<span>{tick}</span>{/each}</div>
{#if intervals.length}
  <label class="intervalPicker">
    Interval
    <select aria-label="Choose energy interval" value={selectedStartUtc} onchange={event => onSelect?.(event.currentTarget.value)}>
      {#each intervals as interval (interval.startUtc)}
        <option value={interval.startUtc}>{interval.startLabel}{interval.complete ? '' : ' · Partial'}</option>
      {/each}
    </select>
  </label>
{:else}
  <small>No intervals available</small>
{/if}
