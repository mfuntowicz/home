<script>
  import {kWh} from '../domain/viewModel.js'
  let {view, connection} = $props()
  const live = $derived(connection === 'Live')
  const clock = new Intl.DateTimeFormat('en-GB', {
    timeZone:'Europe/Paris', hour:'2-digit', minute:'2-digit', second:'2-digit'
  })

  function label(kind) {
    if (kind === 'rgb') return 'RGB'
    if (kind === 'wan_status') return 'WAN status'
    return kind[0].toUpperCase() + kind.slice(1).replaceAll('_', ' ')
  }

  function reading({kind, value, unit}) {
    if (value === null) return '—'
    if (typeof value === 'boolean') {
      if (kind === 'power') return value ? 'On' : 'Off'
      return value ? 'Yes' : 'No'
    }
    if (Array.isArray(value)) return `RGB(${value.join(', ')})`
    if (unit === 'symbol') return String(value).replaceAll('_', ' ')
    if (unit === 'tenths_c') return (value / 10).toFixed(1) + ' °C'
    if (unit === 'percent') return value + '%'
    if (unit === 'Wh') return kWh(value, 3) + ' kWh'
    return value + ' ' + unit
  }
</script>

{#snippet signal(item)}
  {label(item.kind)} · {reading(item)}
  {#if item.quality !== 'confirmed'}<small> ({item.quality})</small>{/if}
{/snippet}

{#snippet entry(item)}
  <li>
    <small>{clock.format(item.at)}</small> {item.name} ·
    {#if 'available' in item}
      {item.available ? 'Available' : 'Unavailable'}
    {:else}
      {@render signal(item)}
    {/if}
  </li>
{/snippet}

{#if !live}<small>Updates paused · reconnecting</small>{/if}
{#if view.activity.length}
  <ol>
    {#each view.activity.slice(0, 2) as item (item.id)}
      {@render entry(item)}
    {/each}
  </ol>
{/if}
<details>
  <summary>Ventuno Q · {view.devices.length} devices · Rev. {view.revision}</summary>
  <div class="readings">
    {#each view.devices as device (device.id)}
      <div>
        <strong>{device.name}</strong>{device.area ? ' · ' + device.area : ''}
        {#if !device.available}<small> · Unavailable</small>{/if}
        {#each device.signals as item (item.target)}
          <div>{@render signal(item)}
            {#if item.observed_utc_ms !== null && item.observed_utc_ms <= 8640000000000000}
              <small> · {clock.format(item.observed_utc_ms)}</small>
            {/if}
          </div>
        {/each}
      </div>
    {:else}
      No devices exported.
    {/each}
    {#if view.activity.length > 2}
      <strong>Earlier updates</strong>
      <ol>
        {#each view.activity.slice(2) as item (item.id)}
          {@render entry(item)}
        {/each}
      </ol>
    {/if}
  </div>
</details>

<style>
  ol,details{margin:8px 0 0;padding:0;list-style:none;font-size:14px;overflow-wrap:anywhere}
  li+li,.readings>div+div{margin-top:8px}
  summary{cursor:pointer;color:var(--blue);font-size:13px}
  .readings{max-height:18rem;overflow:auto;margin-top:8px;color:var(--sub)}
  .readings>div{border-top:1px solid var(--line);padding:6px 0}
</style>
