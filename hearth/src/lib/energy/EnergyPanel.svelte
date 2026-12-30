<script>
  import {Activity} from '@lucide/svelte'
  import EnergyPlot from './EnergyPlot.svelte'
  import FlowTotals from './FlowTotals.svelte'
  import LiveEnergyPlot from './LiveEnergyPlot.svelte'
  import {energyLabel, measuredDuration} from './format.js'
  import {energyWindow} from '../domain/meterWindow.js'
  import {parisHour} from '../domain/time.js'
  import {flowValue, selectedEnergyInterval} from '../domain/viewModel.js'

  let {
    energyView, selectedStartUtc = '', onSelect, meter = null, now = Date.now(),
    minutes = $bindable(60), pinAt = $bindable(null)
  } = $props()
  const selected = $derived(selectedEnergyInterval(energyView, selectedStartUtc))
  const flows = ['Import', 'Solar', 'Export']
  const period = $derived(meter ? energyWindow(meter.samples, now, minutes) : null)
  const durationMs = $derived(minutes * 60_000)
  const pinned = $derived.by(() => {
    if (pinAt == null || !period?.coverageMs) return null
    // The window rolls with each poll. Keep the bin containing the original
    // end timestamp, not the column that happened to be under the pointer.
    const index = Math.ceil((pinAt - period.start) / durationMs) - 1
    const bin = period.intervals[index]
    if (bin?.importWh == null && bin?.solarWh == null && bin?.exportWh == null) return null
    return index
  })
  const displayed = $derived(!meter ? selected : pinned == null ? period.totals : period.intervals[pinned])
  const readings = $derived(displayed ? [displayed.importWh, displayed.solarWh, displayed.exportWh] : [])
</script>

<section class={['energyBlock', meter && 'energy surface']} aria-label={meter ? '24 h energy' : 'Hourly energy'}>
  <div class={meter ? 'history' : 'energy surface'}>
    <div class="row">
      <h2><Activity /> {meter ? 'Energy · 24 h' : 'Energy · kWh'}</h2>
      {#if meter}
        <div class="resolution" role="group" aria-label="Energy bar duration">
          {#each [60, 15] as duration (duration)}
            <button type="button" aria-pressed={minutes === duration} onclick={() => {
              if (minutes !== duration) pinAt = null
              minutes = duration
            }}>
              {duration === 60 ? '1 h' : '15 min'}
            </button>
          {/each}
        </div>
      {:else if selected}
        <small>{selected.startLabel} – {selected.endLabel}{selected.complete ? '' : ' · Partial'}</small>
      {/if}
    </div>
    {#if meter}
      {#key minutes}
        <LiveEnergyPlot window={period} {pinned} onPin={at => pinAt = at} />
      {/key}
    {:else}
      <EnergyPlot intervals={energyView.intervals} selectedStartUtc={selected?.startUtc} {onSelect} />
    {/if}
    <div class="labels" role="group" aria-label={meter && pinned == null ? '24 h energy totals' : 'Selected interval'} aria-live={meter ? 'off' : 'polite'}>
      {#if pinned != null}
        <small class="selection">
          <button type="button" aria-label="Show 24 h energy totals" onclick={() => pinAt = null}>
            {parisHour(displayed.at - durationMs)} – {parisHour(displayed.at)} ×
          </button>
          {#if period.coverageMs < period.end - period.start}
            Partial day · {measuredDuration(period.coverageMs)} measured
          {/if}
        </small>
      {:else if period?.coverageMs}
        <small>{period.coverageMs < period.end - period.start ? 'Partial totals' : 'Totals'} · {measuredDuration(period.coverageMs)} measured</small>
      {/if}
      {#each readings as value, index (flows[index])}
        <span class={'tag c' + index}>{flows[index]}
          <b>{meter ? energyLabel(value, index === 2) : flowValue(value, index === 2)}</b>
        </span>
      {/each}
    </div>
  </div>
  <FlowTotals totals={energyView.intervals.length ? energyView.totals : null} {meter} />
</section>

<style>
  .history{min-width:0;align-self:center}
  .energyBlock.energy{grid-template-columns:minmax(0,1fr) max-content;column-gap:clamp(12px,1.5cqw,20px)}
  .labels small{flex-basis:100%}
  .selection{display:flex;align-items:center;gap:4px 10px;flex-wrap:wrap}
  .energy .selection button{min-height:30px;padding:0 10px;background:#22324e;color:#b0d7ff;font-size:12px}
  .resolution{display:flex;align-items:center;padding:2px;gap:2px;background:#0b132b99;border:1px solid #91b9ef30;border-radius:9px}
  .energy .resolution button{min-height:26px;padding:0 10px;font-size:12px;border-radius:6px;color:#c3d4ef;white-space:nowrap}
  .energy .resolution button[aria-pressed=true]{background:#354e76;color:#fff}
  @container (max-width:525px){
    .energyBlock.energy{grid-template-columns:minmax(0,1fr);row-gap:14px}
    .energy .resolution button{padding:0 6px}
  }
</style>
