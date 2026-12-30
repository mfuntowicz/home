<script>
  import {Wifi, X} from '@lucide/svelte'
  import LiveActivity, {wanStatus} from '../activity/LiveActivity.svelte'
  import DnsPanel from '../dns/DnsPanel.svelte'
  import {demoNetwork} from '../domain/demoNetwork.js'

  let {session, now} = $props()
  const demo = $derived(session.gateway.kind === 'fixture')
  const connection = $derived(session.connectionLabel)
  const view = $derived(session.liveView)
  const current = $derived(connection === 'Live' ? view : null)
  const mapping = $derived(current && session.notices.find(item => item.id === 'notice.live'))
  const dnsStatus = $derived.by(() => {
    if (!current) return '—'
    if (!current.dns) return 'Not enabled'
    if (current.dns.status === 'ready') return 'Shared'
    if (current.dns.status === 'loading') return 'Loading'
    return 'Unavailable'
  })
  let selected = $state.raw(null)

  function hour(index) {
    return String((16+index)%24).padStart(2,'0') + ':00'
  }
</script>

{#snippet metric(label,value)}
  <div><small>{label}</small><strong>{value}</strong></div>
{/snippet}

{#snippet counts(host)}
  <td>{host.queries}</td><td>{host.cached}</td><td>{host.forwarded}</td><td>{host.blocked}</td>
{/snippet}

<section class="network surface" class:live={!demo} aria-label="Network">
  <div class="row heading">
    <h2><Wifi /> Internet & DNS</h2>
    <small>{demo ? 'Last 24 hours · Sample data' : 'Ventuno Q · Aggregate DNS only'}</small>
  </div>
  {#if demo}
    {@const host = selected ?? demoNetwork.hosts[0]}
    {@const peak = Math.max(...demoNetwork.series)}
    <div class="internet">
      {@render metric('Internet','Connected')}
      {@render metric('Latency','12 ms')}
      {@render metric('DNS filtering','Enabled')}
      {@render metric('Devices',demoNetwork.hosts.length)}
    </div>
    <h3>DNS requests · {demoNetwork.queries.toLocaleString('en-GB')}</h3>
    <div class="networkPlot">
      {#each demoNetwork.series as count,i (hour(i))}
        {@const description = `${hour(i)} · ${count} queries`}
        <div title={description} style:height={count/peak*100+'%'}><span class="sr-only">{description}</span></div>
      {/each}
    </div>
    <div class="row" aria-hidden="true">
      {#each [0,6,12,18,24] as offset (offset)}<small>{hour(offset)}</small>{/each}
    </div>
    <h3>By device</h3>
    <div class="scroll">
      <table aria-label="DNS requests by device">
        <thead><tr><th>Device</th><th>Queries</th><th>Cached</th><th>Forwarded</th><th>Blocked</th></tr></thead>
        <tbody>
          {#each demoNetwork.hosts as item (item.name)}
            <tr class:focused={host === item}>
              <th scope="row"><button type="button" aria-pressed={host === item} onclick={() => selected = item}>{item.name}</button></th>
              {@render counts(item)}
            </tr>
          {/each}
        </tbody>
        <tfoot><tr><th scope="row">All devices</th>{@render counts(demoNetwork)}</tr></tfoot>
      </table>
    </div>
    <p class="insight" role="status">{host.name} · {(100*host.cached/host.queries).toFixed(1)}% cached · {(100*host.blocked/host.queries).toFixed(1)}% blocked</p>
  {:else}
    <div class="internet">
      {@render metric('Home link',connection)}
      {@render metric('Internet',current ? wanStatus(current.devices) : '—')}
      {@render metric('DNS history',dnsStatus)}
      {@render metric('Shared devices',current?.devices.length ?? '—')}
    </div>
    <DnsPanel dns={current?.dns} {now} status={!current && session.domain.status === 'ready' ? 'unavailable' : session.domain.status} />
    {#if mapping}
      <div class="notice">
        <small>{mapping.text}</small>
        <button type="button" aria-label={'Dismiss ' + mapping.text} onclick={() => session.dismissNotice(mapping.id)}><X /></button>
      </div>
    {/if}
    {#if view}<LiveActivity {view} {connection} />{/if}
  {/if}
</section>

<style>
  .network.surface{padding:clamp(12px,2.2cqw,28px)}
  .heading{padding-bottom:18px;border-bottom:1px solid var(--line)}
  .heading h2{font-size:21px}
  .heading h2 :global(svg){color:var(--blue);width:22px;height:22px}
  .internet{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:20px 0}
  .internet>div{background:var(--tint);padding:13px 16px;border-radius:14px;overflow-wrap:anywhere}
  .internet strong{display:block;color:var(--blue);font-size:clamp(15px,2cqw,24px);margin-top:6px}
  h3{margin:22px 0 10px;font-size:14px;font-weight:550;color:var(--sub)}
  .networkPlot{height:142px;display:flex;align-items:end;gap:1.6%;margin-bottom:6px;
    background:repeating-linear-gradient(0deg,#394a65 0 1px,transparent 1px 33.333%)}
  .networkPlot div{flex:1;border-radius:4px 4px 0 0;background:linear-gradient(#a7d6ff,#638bbf)}
  .scroll{overflow:auto}
  table{width:100%;font-size:14px;border-collapse:collapse;white-space:nowrap}
  th,td{font-weight:450;text-align:right;padding:8px 12px;border-bottom:1px solid var(--line)}
  th:first-child{text-align:left}
  th{color:var(--sub)}
  th button{color:var(--blue);padding-inline:6px}
  .focused{background:var(--tint)}
  .network .insight{margin-top:14px;font-size:14px;color:var(--blue)}
  @container dashboard (max-width:715px){
    .network.surface{padding:12px}
    .internet{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin:12px 0}
    .internet>div{padding:12px}
    th,td{padding:4px 8px}
  }
</style>
