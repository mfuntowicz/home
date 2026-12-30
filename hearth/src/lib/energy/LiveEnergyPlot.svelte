<script>
  import {energyLabel} from './format.js'
  let {window: period, pinned, onPin} = $props()

  const intervals = $derived(period.intervals)
  const duration = $derived((period.end - period.start) / intervals.length)
  let hovered = $state(null)
  let focused = $state(null)
  let chart = $state()

  const clock = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Europe/Paris', hour: '2-digit', minute: '2-digit', hourCycle: 'h23'
  })
  // The axis reserves two divisions above zero and one below. Scale for
  // the top of the combined stack, not just its largest segment.
  const stepWh = $derived.by(() => {
    let peak = 1
    for (const interval of intervals) {
      const supply = (interval.solarWh ?? 0) + (interval.importWh ?? 0)
      peak = Math.max(peak, supply / 2, interval.exportWh ?? 0)
    }
    const scale = 10 ** Math.floor(Math.log10(peak))
    return Math.ceil(peak / scale) * scale
  })
  const axisUnit = $derived(2 * stepWh >= 1000 ? 'kWh' : 'Wh')
  const height = wh => (wh * 100 / (3 * stepWh)) + '%'
  const bars = $derived(intervals.map(interval => {
    if (interval.importWh == null && interval.solarWh == null && interval.exportWh == null) return null
    const range = `${clock.format(interval.at - duration)} – ${clock.format(interval.at)}`
    const values = [interval.importWh, interval.solarWh, interval.exportWh].map((wh, i) => energyLabel(wh, i === 2))
    const label = `${range} · Import ${values[0]}, Solar ${values[1]}, Export ${values[2]}`
    return {range, values, label}
  }))
  const last = $derived(bars.findLastIndex(Boolean))
  const tabStop = $derived(bars[focused] ? focused : pinned ?? last)
  const active = $derived(hovered ?? focused)
  const detail = $derived(bars[active])

  function navigate(event) {
    const button = event.currentTarget
    let next
    switch (event.key) {
      case 'ArrowLeft': next = button.previousElementSibling; break
      case 'ArrowRight': next = button.nextElementSibling; break
      case 'Home': next = chart.firstElementChild; break
      case 'End': next = chart.lastElementChild; break
      case 'Escape': onPin(null); focused = null; break
      default: return
    }
    event.preventDefault()
    hovered = null
    next?.focus()
  }

  const ticks = $derived([0, 6, 12, 18].map(hours => clock.format(period.start + hours * 3_600_000)))
</script>

{#if !period.coverageMs}
  <div class="waiting" role="status">Collecting meter readings for the first interval</div>
{:else}
  <div class="plot">
    <div class="axis" aria-hidden="true">
      {#each [2, 1, 0, -1] as factor (factor)}
        <span>{energyLabel(Math.abs(factor) * stepWh, factor < 0, axisUnit)}</span>
      {/each}
    </div>
    <div class="graph">
      <div class="bins liveChart" bind:this={chart} style:--intervals={intervals.length}
        role="group" aria-label="Energy over 24 hours, Paris time">
        {#each intervals as interval, i (period.end - interval.at)}
          {@const bar = bars[i]}
          {#if bar}
            <button type="button" style:grid-column={i + 1} aria-label={bar.label}
              class:active={active === i} aria-pressed={pinned === i}
              tabindex={tabStop === i ? 0 : -1}
              onpointerenter={event => { if (event.pointerType === 'mouse') hovered = i }}
              onpointerleave={() => hovered = null}
              onfocus={event => { if (event.currentTarget.matches(':focus-visible')) focused = i }}
              onblur={() => focused = null}
              onclick={() => onPin(pinned === i ? null : interval.at)}
              onkeydown={navigate}>
              {#if interval.solarWh > 0}
                <span class="c1" class:base={interval.importWh > 0} style:height={height(interval.solarWh)}></span>
              {/if}
              {#if interval.importWh > 0}
                <span class="c0" style:bottom={height(stepWh + (interval.solarWh ?? 0))} style:height={height(interval.importWh)}></span>
              {/if}
              {#if interval.exportWh > 0}
                <span class="c2" style:height={height(interval.exportWh)}></span>
              {/if}
            </button>
          {/if}
        {/each}
      </div>
      {#if detail}
        <div class="energyTip" aria-hidden="true" class:before={active >= intervals.length / 2}
          style:--center={(active + 0.5) / intervals.length * 100 + '%'}>
          <strong>{detail.range}</strong>
          {#each ['Import','Solar','Export'] as name, i (name)}
            <div class={'tag c' + i}>{name}<b>{detail.values[i]}</b></div>
          {/each}
        </div>
      {/if}
    </div>
    <div class="ticks" aria-hidden="true">
      {#each ticks as tick (tick)}<span>{tick}</span>{/each}
      <span>Now</span>
    </div>
  </div>
{/if}

<style>
  .graph{position:relative;min-width:0;container-type:inline-size}
  .liveChart button span{width:80%;max-width:none;box-shadow:inset 0 0 0 1px var(--series);background:color-mix(in srgb,var(--series) 65%,transparent)}
  .liveChart .base{border-radius:0}
  .liveChart button.active{background:#ffffff17}
  .liveChart button.active span,.liveChart button[aria-pressed=true] span{background:var(--series)}
  .energyTip{--width:168px;position:absolute;z-index:2;pointer-events:none;width:var(--width);top:50%;transform:translateY(-50%);
    left:min(calc(100% - var(--width)),calc(var(--center) + 18px));padding:10px 12px;color:#f4f8ff;
    background:#0b132bf5;border:1px solid #7294c277;border-radius:10px;box-shadow:0 6px 16px #0004;font-size:12px}
  .energyTip.before{left:max(0px,calc(var(--center) - var(--width) - 18px))}
  .energyTip .tag{display:flex;align-items:center;font-size:12px;margin-top:4px}
  .energyTip .tag b{margin-left:auto}
  .waiting{height:135px;margin-top:19px;display:grid;place-items:center;color:#c3d4ef;font-size:13px;text-align:center;
    background:repeating-linear-gradient(0deg,#3a506b 0 1px,transparent 1px 33.33333%)}
  .plot{grid-template-columns:max-content minmax(0,1fr);row-gap:0}
  .axis{display:grid;grid-template-rows:repeat(3,1fr) 0;place-items:start end}
  .axis span{position:static}
  .ticks{grid-column:2;margin-left:0}
  @container (max-width:360px){
    .energyTip,.energyTip.before{left:auto;right:0;top:auto;bottom:calc(100% + 6px);transform:none}
  }
  @container (max-width:525px){
    .liveChart,.waiting{height:114px}
    .ticks,.axis{font-size:10px}
  }
  @container (max-width:385px){
    .ticks span:nth-child(even){display:none}
  }
</style>
