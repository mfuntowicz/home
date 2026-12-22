<script>
  import {Zap, Sun, TrendingUp} from '@lucide/svelte'
  import {flowValue} from '../domain/viewModel.js'

  let {totals = {importWh: 0, solarWh: 0, exportWh: 0}} = $props()
  const cards = [
    {id: 'import', label: 'Import', icon: Zap, key: 'importWh'},
    {id: 'solar', label: 'Solar', icon: Sun, key: 'solarWh'},
    {id: 'export', label: 'Export', icon: TrendingUp, key: 'exportWh'}
  ]
</script>

<div class="cards" role="group" aria-label="Energy totals through 16:00">
  {#each cards as card, index (card.id)}
    {@const Icon = card.icon}
    <div class={'stat surface c' + index}>
      <div class="statname"><Icon />{card.label}</div>
      <strong>{flowValue(totals[card.key], index === 2)} <small>kWh</small></strong>
    </div>
  {/each}
</div>
