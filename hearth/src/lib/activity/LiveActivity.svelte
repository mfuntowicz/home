<script module>
  // The relay being connected is not evidence that the home's WAN is up.
  export function wanStatus(devices) {
    let status = 'Unknown'
    for (const device of devices) {
      if (!device.available) continue
      for (const signal of device.signals) {
        if (signal.kind !== 'wan_status' || signal.quality !== 'confirmed') continue
        if (signal.value === 'degraded') return 'Degraded'
        if (signal.value !== 'up' && signal.value !== 'down') continue
        const next = signal.value === 'up' ? 'Connected' : 'Down'
        if (status !== 'Unknown' && status !== next) return 'Degraded'
        status = next
      }
    }
    return status
  }
</script>

<script>
  import {kWh} from '../domain/viewModel.js'
  let {view, connection, onNetwork, compact = !!onNetwork} = $props()
  const live = $derived(connection === 'Live')
  const clock = new Intl.DateTimeFormat('en-GB', {
    timeZone:'Europe/Paris', hour:'2-digit', minute:'2-digit', second:'2-digit'
  })
  const outage = $derived.by(() => {
    if (connection === 'Offline') return 'Home offline'
    if (connection === 'Delayed') return 'Updates delayed'
    if (!live || !view) return null
    const wan = wanStatus(view.devices)
    if (wan === 'Down') return 'Internet down'
    if (wan === 'Degraded') return 'Internet degraded'
    return null
  })

  function householdEvent(item) {
    if ('available' in item) return !outage
    if (item.quality !== 'confirmed') return false
    switch (item.kind) {
      case 'motion': return item.value === true
      case 'contact': case 'button': case 'event': case 'machine_state': return true
      case 'device_status': return !outage && (item.value === 'offline' || item.value === 'degraded')
      default: return false
    }
  }

  // Surface household events, not polling samples or repeated WAN changes.
  const events = $derived.by(() => {
    const latest = []
    if (!live || !view) return latest
    for (const item of view.activity) {
      if (!householdEvent(item)) continue
      latest.push(item)
      if (latest.length === 2) break
    }
    return latest
  })

  function label(kind) {
    if (kind === 'rgb') return 'RGB'
    if (kind === 'wan_status') return 'WAN status'
    return kind[0].toUpperCase() + kind.slice(1).replaceAll('_', ' ')
  }

  function reading({kind, value, unit, quality}) {
    if (kind === 'event' && value === null && quality === 'confirmed') return 'Triggered'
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

{#if compact}
  {#if outage}
    <div class="outage" role="status">
      {outage}
      {#if onNetwork}
        <button type="button" onclick={onNetwork}>Network</button>
      {:else}
        <a href="#network">Network</a>
      {/if}
    </div>
  {/if}
  {#if events.length}
    <ol>
      {#each events as item (item.id)}
        {@render entry(item)}
      {/each}
    </ol>
  {:else if !outage}
    <small>{live ? 'No recent household events' : 'Connecting to home'}</small>
  {/if}
{:else if view}
  <h3>Latest activity</h3>
  {#if !live}<small>Updates paused · showing last known readings</small>{/if}
  {#if view.activity.length}
    <ol>
      {#each view.activity.slice(0, 2) as item (item.id)}
        {@render entry(item)}
      {/each}
    </ol>
  {:else}
    <small>No recent updates</small>
  {/if}
  <details>
    <summary>Ventuno Q · {view.devices.length} devices · Rev. {view.revision}</summary>
    <!-- svelte-ignore a11y_no_noninteractive_tabindex (Scrollable inventory and history support Page Up and Page Down.) -->
    <div class="readings" role="region" aria-label="Device readings and earlier updates" tabindex="0">
      <div class="inventory">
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
      </div>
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
{/if}

<style>
  h3{margin:18px 0 6px;font-size:15px}
  ol,details{margin:8px 0 0;padding:0;list-style:none;font-size:14px;overflow-wrap:anywhere}
  li+li{margin-top:8px}
  summary{cursor:pointer;color:var(--blue);padding:10px 0}
  .readings{max-height:min(24rem,55dvh);overflow:auto;color:var(--sub)}
  .inventory{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,260px),1fr));gap:10px;margin-bottom:12px}
  .inventory>div{background:var(--tint);padding:12px;border-radius:12px}
  strong{color:var(--ink)}
  .outage{display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;font-size:14px;color:#ffcf88}
  .outage :is(button,a){padding:0 12px;color:var(--blue);background:var(--tint)}
</style>
