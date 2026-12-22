<script>
  import {Activity} from '@lucide/svelte'
  import EnergyPlot from './EnergyPlot.svelte'
  import FlowTotals from './FlowTotals.svelte'
  import {flowValue, selectedEnergyInterval} from '../domain/viewModel.js'

  let {energyView, selectedStartUtc = '', onSelect} = $props()
  const selected = $derived(selectedEnergyInterval(energyView, selectedStartUtc))
  const flows = ['Import', 'Solar', 'Export']
</script>

<div class="energyBlock">
  <section class="energy surface" aria-label="Hourly energy">
    <div class="row">
      <h2><Activity /> Energy · kWh</h2>
      {#if selected}<small>{selected.startLabel} – {selected.endLabel}{selected.complete ? '' : ' · Partial'}</small>{/if}
    </div>
    <EnergyPlot intervals={energyView.intervals} selectedStartUtc={selected?.startUtc} {onSelect} />
    <div class="labels" aria-live="polite">
      {#if selected}
        {#each [selected.importWh, selected.solarWh, selected.exportWh] as value, index (flows[index])}
          <span class={'tag c' + index}>{flows[index]} <b>{flowValue(value, index === 2)}</b></span>
        {/each}
      {/if}
    </div>
  </section>
  <FlowTotals totals={energyView.totals} />
</div>
