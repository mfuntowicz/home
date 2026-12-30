<script>
  import {House, Zap, Sun, TrendingUp} from '@lucide/svelte'
  import {flowValue} from '../domain/viewModel.js'

  let {totals = null, meter = null} = $props()
  const live = $derived(meter !== null)
  const flows = [
    {id:'import', label:'Import', icon:Zap, color:'c0'},
    {id:'solar', label:'Solar', icon:Sun, color:'c1'},
    {id:'export', label:'Export', icon:TrendingUp, color:'c2'}
  ]
  const power = [
    {id:'consumption', label:'Consumption', icon:House, color:'consumption', hint:'Solar + import, before export'},
    ...flows
  ]
</script>

<div class={['cards', {meter:live}]} role="group" aria-label={live ? 'Current power in watts' : 'Energy totals through 16:00'}>
  {#each live ? power : flows as card (card.id)}
    {@const Icon = card.icon}
    {@const value = live ? meter[card.id + 'W'] : totals?.[card.id + 'Wh']}
    <div class={['stat', card.color, {surface:!live}]} title={card.hint}>
      <div class="statname"><Icon />{card.label}</div>
      <strong>{live ? value ?? '—' : flowValue(value, card.id === 'export')} <small>{live ? 'W' : 'kWh'}</small></strong>
    </div>
  {/each}
</div>

<style>
  .cards.meter{grid-template-rows:repeat(4,1fr);gap:6px;min-width:0}
  .meter .stat{min-width:0;justify-items:center;gap:2px;padding:6px 12px;border-radius:12px;background:#a6d4ff10}
  .meter .consumption{--series:#80e2ce;background:#68dcc815}
  .meter .statname{font-size:12px;gap:6px;color:#d4e0f6}
  .meter .statname :global(svg){width:15px;height:15px;color:var(--series)}
  .meter .stat strong{font-size:clamp(18px,1.8cqw,23px);line-height:1.05}
  .meter .stat strong small{color:#c3d4ef}
  @container (max-width:900px){
    .meter .stat{padding-inline:7px}
    .meter .statname{font-size:11px;gap:4px}
  }
  @container (max-width:525px){
    .cards.meter{grid-template-columns:repeat(2,minmax(0,1fr));grid-template-rows:repeat(2,1fr)}
    .meter .stat{padding:8px 10px}
    .meter .stat strong{display:block}
    .meter .statname :global(svg){display:block}
  }
</style>
