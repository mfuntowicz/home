<script>
  import {parisHour} from '../domain/time.js'

  let {period, minutes, count} = $props()
  const clock = new Intl.DateTimeFormat('en-GB', {
    timeZone:'Europe/Paris', hour:'2-digit', minute:'2-digit', hourCycle:'h23', timeZoneName:'shortOffset'
  })
  const axis = new Intl.NumberFormat('en-GB',{notation:'compact',maximumFractionDigits:1})
  const ticks = $derived([0,6,12,18].map(hours => parisHour(period.start + hours*3_600_000)))
  const bars = $derived.by(() => {
    const result = []
    for (const [i,bar] of period.intervals.entries()) {
      if (!bar.coverage) continue
      const next = period.intervals[i+1]
      const range = `${clock.format(bar.start)} – ${next ? clock.format(next.start) : 'Now'}`
      const coverage = `${bar.coverage} of ${minutes} min`
      const values = `Queries ${count.format(bar.queries)}, Served ${count.format(bar.served)}, Blocked ${count.format(bar.blocked)}`
      // A rolling interval stays in the same keyboard slot as the clock advances.
      result.push({bar, slot:period.end-bar.start, column:i+1, range, coverage, label:`${range} · ${values} · ${coverage}`})
    }
    return result
  })
  const step = $derived.by(() => {
    let peak = 1
    for (const {bar} of bars) peak = Math.max(peak, bar.served/2, bar.blocked)
    const scale = 10 ** Math.floor(Math.log10(peak))
    return Math.ceil(peak / scale) * scale
  })
  const height = value => value * 100 / (3*step) + '%'
  let hovered = $state(null)
  let pinned = $state(null)
  const selected = $derived(pinned === null ? null : bars.find(item => item.slot === pinned))
  const detail = $derived(hovered === null ? selected : bars.find(item => item.slot === hovered))

  function navigate(event) {
    const button = event.currentTarget
    let next
    switch (event.key) {
      case 'ArrowLeft': next = button.previousElementSibling; break
      case 'ArrowRight': next = button.nextElementSibling; break
      case 'Home': next = button.parentElement.firstElementChild; break
      case 'End': next = button.parentElement.lastElementChild; break
      case 'Escape': pinned = null; break
      default: return
    }
    event.preventDefault()
    hovered = null
    next?.focus()
  }
</script>

<div class="plot">
  <div class="axis" aria-hidden="true">
    {#each [2,1,0,-1] as factor (factor)}
      <span>{axis.format(factor * step)}</span>
    {/each}
  </div>
  <div class="graph">
    <div class="bins dnsChart" style:--intervals={period.intervals.length} role="group"
      aria-label="DNS queries over 24 hours, Paris time. Served above zero, blocked below. Blank intervals have no data.">
      {#each bars as item (item.slot)}
        {@const bar = item.bar}
        <button type="button" aria-label={item.label} aria-pressed={pinned === item.slot}
          tabindex={(selected ?? bars.at(-1)) === item ? 0 : -1} style:grid-column={item.column}
          class:active={detail === item}
          onpointerenter={event => { if (event.pointerType === 'mouse') hovered = item.slot }}
          onpointerleave={() => hovered = null}
          onfocus={event => { if (event.currentTarget.matches(':focus-visible')) pinned = item.slot }}
          onblur={() => pinned = null}
          onclick={() => pinned = pinned === item.slot ? null : item.slot}
          onkeydown={navigate}>
          {#if bar.served}
            <span class="served" style:height={height(bar.served)}></span>
          {/if}
          {#if bar.blocked}
            <span class="blocked" style:height={height(bar.blocked)}></span>
          {/if}
          {#if !bar.served && !bar.blocked}<i aria-hidden="true"></i>{/if}
        </button>
      {/each}
    </div>
    {#if detail}
      <div class="dnsTip" aria-hidden="true" class:before={detail.column > period.intervals.length/2}
        style:--center={(detail.column-0.5)/period.intervals.length*100 + '%'}>
        <strong>{detail.range}</strong>
        <div>Queries <b>{count.format(detail.bar.queries)}</b></div>
        <div class="tag served">Served <b>{count.format(detail.bar.served)}</b></div>
        <div class="tag blocked">Blocked <b>{count.format(detail.bar.blocked)}</b></div>
        <small>{detail.coverage}</small>
      </div>
    {/if}
  </div>
</div>
<div class="ticks" aria-hidden="true">
  {#each ticks as tick (tick)}<span>{tick}</span>{/each}
  <span>Now</span>
</div>
<label class="intervalPicker">
  Interval
  <select aria-label="DNS interval" value={selected?.slot ?? ''}
    onchange={event => pinned = Number(event.currentTarget.value) || null}>
    <option value="">Choose a time</option>
    {#each bars as item (item.slot)}
      <option value={item.slot}>{item.label}</option>
    {/each}
  </select>
</label>

<style>
  .plot{grid-template-columns:38px minmax(0,1fr)}
  .graph{position:relative;min-width:0;container-type:inline-size}
  .served{--series:var(--served)}
  .blocked{--series:var(--blocked)}
  .dnsChart button span{width:80%;max-width:none;min-height:2px;border-radius:3px 3px 0 0;
    box-shadow:inset 0 0 0 1px var(--series);background:color-mix(in srgb,var(--series) 65%,transparent)}
  .dnsChart button span.blocked{top:66.66667%;bottom:auto;border-radius:0 0 3px 3px}
  .dnsChart button i{position:absolute;left:50%;top:66.66667%;transform:translate(-50%,-50%);width:min(5px,100%);height:5px;background:#d3dff7;border-radius:50%}
  .dnsChart button.active{background:#ffffff17}
  .dnsChart button.active span{background:var(--series)}
  .ticks{margin-left:46px}
  .dnsTip{--width:min(206px,100%);position:absolute;z-index:2;pointer-events:none;width:var(--width);top:50%;transform:translateY(-50%);
    left:min(calc(100% - var(--width)),calc(var(--center) + 18px));padding:10px 12px;color:#f4f8ff;
    background:#0b132bf5;border:1px solid #7294c277;border-radius:10px;box-shadow:0 6px 16px #0004;font-size:12px}
  .dnsTip.before{left:max(0px,calc(var(--center) - var(--width) - 18px))}
  .dnsTip div{display:flex;align-items:center;font-size:12px;margin-top:4px;white-space:normal}
  .dnsTip div b{margin-left:auto;overflow-wrap:anywhere}
  .dnsTip small{display:block;margin-top:4px;font-size:11px;color:#c3d4ef}
  @container dashboard (width > 715px){
    .plot{min-height:68px;grid-template-rows:minmax(0,1fr)}
    .dnsChart{height:100%}
  }
  @container (max-width:440px){
    .dnsTip,.dnsTip.before{left:auto;right:0;top:auto;bottom:calc(100% + 6px);transform:none}
  }
  @container (max-width:525px){
    .plot{grid-template-columns:34px minmax(0,1fr)}
    .ticks{margin-left:38px}
    .ticks,.axis{font-size:10px}
  }
  @container (max-width:385px){
    .ticks span:nth-child(even){display:none}
  }
</style>
