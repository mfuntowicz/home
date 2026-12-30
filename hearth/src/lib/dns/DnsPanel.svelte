<script>
  import {ArrowDown, ArrowUp, Globe, List} from '@lucide/svelte'
  import {dnsWindow} from '../domain/dnsWindow.js'
  import {parisHour} from '../domain/time.js'
  import DnsPlot from './DnsPlot.svelte'

  let {dns, now, status} = $props()
  let minutes = $state(60)
  const period = $derived(status === 'ready' && dns?.rows ? dnsWindow(dns.rows, now, minutes) : null)
  const totals = $derived(period?.totals)
  const count = new Intl.NumberFormat('en-GB')
  const percent = new Intl.NumberFormat('en-GB',{style:'percent',maximumFractionDigits:1})
  const cards = [
    {id:'queries', label:'Number of Queries', icon:List},
    {id:'served', label:'Served', icon:ArrowUp},
    {id:'blocked', label:'Blocked', icon:ArrowDown}
  ]
  const share = $derived.by(() => {
    if (!totals?.queries) return null
    const ratio = totals.blocked / totals.queries
    if (ratio > 0 && ratio < 0.001) return '<0.1%'
    if (ratio < 1 && ratio > 0.999) return '>99.9%'
    return percent.format(ratio)
  })
  const message = $derived.by(() => {
    if (status === 'offline') return 'DNS history unavailable · home offline'
    if (status === 'unavailable') return 'DNS history unavailable'
    if (status !== 'ready' || dns?.status === 'loading') return 'Loading DNS history'
    if (!dns) return 'DNS history not enabled'
    if (!period) return 'DNS history unavailable'
    if (period.stale) return 'Stale · no DNS readings in the last 24 h'
    return 'Collecting DNS readings for the first interval'
  })
</script>

<section class="dns energyBlock energy" aria-label="24 h DNS">
  <div class="history">
    <div class="row">
      <h2><Globe /> DNS · 24 h</h2>
      <div class="resolution" role="group" aria-label="DNS bar duration">
        {#each [60,15] as duration (duration)}
          <button type="button" aria-pressed={minutes === duration} onclick={() => minutes = duration}>
            {duration === 60 ? '1 h' : '15 min'}
          </button>
        {/each}
      </div>
    </div>
    {#if totals}
      {#key minutes}
        <DnsPlot {period} {minutes} {count} />
      {/key}
      <div class="summary">
        {#if totals.queries > totals.served + totals.blocked}
          <small>Includes failed and policy-denied queries.</small>
        {/if}
        <small>
          {#if period.stale}Stale · last {parisHour(period.latest)} · {/if}
          {period.coverage < 1440 ? 'Partial · ' : ''}{count.format(period.coverage)} of 1,440 min
        </small>
      </div>
    {:else}
      <div class="waiting" role="status">{message}</div>
    {/if}
  </div>
  <div class="cards" role="group" aria-label="24 h DNS totals">
    {#each cards as card (card.id)}
      {@const Icon = card.icon}
      <div class={['stat',card.id]}>
        <div class="statname"><Icon />{card.label}</div>
        <div class="value">
          <strong>{totals ? count.format(totals[card.id]) : '—'}</strong>
          {#if card.id === 'blocked' && share}
            <small title="Share of all queries">{share} <span class="sr-only">blocked</span></small>
          {/if}
        </div>
      </div>
    {/each}
  </div>
</section>

<style>
  .dns{--served:#80e2ce;--blocked:#ff9e92;column-gap:clamp(12px,1.5cqw,20px)}
  .dns.energyBlock{padding:0}
  .dns :global(.dnsChart){height:88px}
  .history{min-width:0;align-self:center}
  .queries{--series:var(--ice)}
  .served{--series:var(--served)}
  .blocked{--series:var(--blocked)}
  .resolution,.summary,.value{display:flex;align-items:center}
  .resolution{padding:2px;gap:2px;background:#0b132b99;border:1px solid #91b9ef30;border-radius:9px}
  .resolution button{min-height:34px;padding:0 10px;font-size:12px;border-radius:6px;color:#c3d4ef;white-space:nowrap}
  .resolution button[aria-pressed=true]{background:#354e76;color:#fff}
  .waiting{min-height:68px;margin:13px 0 24px;display:grid;place-items:center;color:#c3d4ef;font-size:13px;text-align:center;
    background:repeating-linear-gradient(0deg,#3a506b 0 1px,transparent 1px 33.33333%)}
  .summary{gap:3px 12px;flex-wrap:wrap;margin-top:6px}
  .summary small{white-space:normal;font-size:12px}
  .summary small:last-child{margin-left:auto}
  .cards{min-width:0;gap:5px;grid-template-rows:repeat(3,auto)}
  .cards .stat{min-width:0;gap:2px;padding:5px 10px;border-radius:12px;background:color-mix(in srgb,var(--series) 8%,transparent)}
  .cards .statname{font-size:12px;gap:5px;color:var(--series)}
  .cards .statname :global(svg){width:15px;height:15px;color:var(--series)}
  .value{gap:3px 8px;align-items:baseline;flex-wrap:wrap;min-width:0}
  .value strong{font-size:clamp(18px,1.8cqw,23px);line-height:1.05;white-space:normal;overflow-wrap:anywhere;min-width:0}
  .value small{font-size:12px;font-weight:600;color:var(--blocked);background:#ff9e921a;padding:1px 5px;border-radius:6px}
  @container dashboard (width > 715px){
    .dns.energyBlock{flex:1 0 auto;align-content:stretch}
    .history{align-self:stretch;display:grid;grid-template-columns:minmax(0,1fr);grid-template-rows:auto 1fr}
  }
  @container dashboard (width > 900px){
    .dns.energyBlock{grid-template-columns:minmax(0,1fr) clamp(148px,13.5cqw,168px)}
  }
  @container (max-width:900px){
    .cards .stat{padding-inline:7px}
    .cards .statname{font-size:11px;gap:4px}
  }
  @container (max-width:525px){
    .dns.energyBlock{grid-template-columns:minmax(0,1fr);row-gap:14px}
    .resolution button{padding:0 6px}
    .cards{grid-template-columns:repeat(3,minmax(0,1fr));grid-template-rows:auto}
    .cards .stat{justify-items:start;align-content:start;padding:7px}
    .cards .statname{min-height:2.7em}
    .value strong{display:block}
  }
  @container (max-width:385px){
    .cards .statname :global(svg){display:none}
    .summary small:last-child{margin-left:0}
  }
</style>
