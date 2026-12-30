<script>
  import {Lightbulb, MapPin, Thermometer} from '@lucide/svelte'
  import PercentSlider from '../controls/PercentSlider.svelte'
  import ClimateControl from '../controls/ClimateControl.svelte'
  import {commandBlock} from '../domain/gateway.js'
  import {LEVEL_BY_ID, ZONES_BY_LEVEL, isSolarZoneId} from '../domain/ids.js'
  import {parisHour} from '../domain/time.js'
  import {climateAllowed, climateForZone, entitiesForZone, sensorForZone} from '../domain/viewModel.js'

  let {session, view, filter, onFilter, onLocate} = $props()
  const floors = ['ground', 'upstairs', 'basement', 'outside']
  const domain = $derived(session.domain)
  const lights = $derived(view === 'lights')
  const levels = $derived(lights ? floors : floors.filter(climateAllowed))
  const stale = $derived(!domain.connected || domain.needsResync)
  const summary = $derived.by(() => {
    if (stale) return session.connectionLabel
    let reporting = 0, active = 0
    for (const zoneId in domain.bindingsByZone) {
      const binding = domain.bindingsByZone[zoneId]
      const report = domain.entities[lights ? binding.lightId : binding.climateId]?.reported
      if (report?.quality !== 'ok') continue
      reporting++
      if (lights ? report.value.brightnessPct > 0 : report.value.mode !== 'off') active++
    }
    if (!reporting) return 'No current readings'
    return lights ? `${active} on` : `${active} in Heat or Cool mode`
  })
</script>

{#snippet locate(zoneId, name)}
  <button class="jump" title="Locate on house" onclick={() => onLocate(zoneId)}>{name} <MapPin /></button>
{/snippet}

{#snippet observed(report)}
  {#if report.observedAt}
    <time datetime={report.observedAt} title={report.observedAt}>{parisHour(report.observedAt)}</time>
  {/if}
  {#if stale || report.quality === 'stale'} · Stale{/if}
{/snippet}

{#snippet lighting(zoneId, name, light)}
  {@const report = light?.reported}
  {#if report?.value && (report.quality === 'ok' || report.quality === 'stale')}
    {@const brightness = report.value.brightnessPct}
    {@const blocked = commandBlock(domain, light, 'light.set')}
    <div class="row">
      {@render locate(zoneId, name)}
      <button class="switch" aria-label={'Switch ' + name + ' lights'} aria-pressed={brightness > 0}
        disabled={Boolean(commandBlock(domain, light, 'light.set', {brightnessPct:brightness ? 0 : 100}))}
        onclick={() => session.toggleLight(zoneId)}>
        <Lightbulb /> {brightness ? 'On' : 'Off'}
      </button>
    </div>
    <div class="lighting">
      {#key light.id}
        <PercentSlider label={name + ' brightness'} actual={brightness} disabled={Boolean(blocked)}
          min={light.capabilities.brightnessPct.min} max={light.capabilities.brightnessPct.max}
          onCommit={value => session.setBrightness(zoneId, value)} />
      {/key}
    </div>
    <small>{@render observed(report)}</small>
  {:else}
    <div class="row">{@render locate(zoneId, name)} <small>Light unavailable</small></div>
  {/if}
{/snippet}

{#snippet climate(zoneId, name, unit)}
  {@const sensor = sensorForZone(domain, zoneId)}
  {@const control = climateForZone(domain, zoneId)}
  <div class="row">
    {@render locate(zoneId, name)}
    <small>{sensor.temperatureC ?? control.measuredC ?? '—'}°C · {sensor.humidityPct ?? '—'}% RH</small>
  </div>
  {#if sensor.temperatureC != null || sensor.humidityPct != null}
    <small>Room · {@render observed(sensor)}</small>
  {/if}
  {#if unit && control.targetC != null}
    <ClimateControl
      mode={control.mode}
      targetC={control.targetC}
      measuredC={control.measuredC}
      minC={control.minC}
      maxC={control.maxC}
      stepC={control.stepC}
      lockout={control.lockout}
      supported={unit.capabilities.modes}
      disabled={Boolean(commandBlock(domain, unit, 'climate.set', {mode:'off'}))}
      onSetMode={mode => { if (mode !== control.mode) session.setClimateMode(zoneId, mode) }}
      onAdjustTarget={delta => session.adjustTarget(zoneId, delta)}
    />
    <small>Climate · {@render observed(control)}{control.lockout ? ' · Locked · Off only' : ''}</small>
  {:else}
    <div><small>Climate unavailable</small></div>
  {/if}
{/snippet}

<section class="rooms surface">
  <div class="row heading">
    <h2>{#if lights}<Lightbulb /> Lights{:else}<Thermometer /> Climate{/if} <small>{summary}</small></h2>
    <div class="filters" role="group" aria-label="Floor">
      <button aria-pressed={filter === 'all'} onclick={() => onFilter('all')}>All</button>
      {#each levels as level (level)}
        <button aria-pressed={filter === level} onclick={() => onFilter(level)}>{LEVEL_BY_ID[level].label}</button>
      {/each}
    </div>
  </div>
  {#if !domain.writable}
    <small class="readonly">Inspect only · {stale ? 'Waiting for the home connection' : 'Live readings'}</small>
  {/if}
  {#each levels as level (level)}
    {#if filter === 'all' || filter === level}
      <h3>{LEVEL_BY_ID[level].label}</h3>
      <div class="devices">
        {#each ZONES_BY_LEVEL[level] as zoneId (zoneId)}
          {#if !isSolarZoneId(zoneId) && domain.zones[zoneId]}
            {@const name = domain.zones[zoneId].displayName}
            {@const related = entitiesForZone(domain, zoneId)}
            {@const pending = session.pendingForZone(zoneId)}
            <div class="device" role="group" aria-label={name}>
              {#if lights}
                {@render lighting(zoneId, name, related.light)}
              {:else}
                {@render climate(zoneId, name, related.climate)}
              {/if}
              {#if pending}<small class="pending" aria-live="polite">{pending}</small>{/if}
            </div>
          {/if}
        {/each}
      </div>
    {/if}
  {/each}
</section>

<style>
  .rooms.surface{padding:clamp(12px,2.2cqw,28px)}
  .heading{padding-bottom:16px;border-bottom:1px solid var(--line)}
  .heading h2{flex-wrap:wrap;font-size:21px}
  .heading h2 :global(svg){color:var(--blue);width:22px;height:22px}
  .filters{display:flex;flex-wrap:wrap;gap:2px;background:var(--tint);padding:3px;border-radius:12px}
  .filters button{min-height:36px;padding:0 12px;color:var(--sub)}
  .filters button[aria-pressed=true]{background:#32517c;color:#d9ecff}
  .rooms h3{margin:20px 0 10px;font-size:14px;font-weight:550;color:var(--sub)}
  .rooms .readonly{display:block;margin-top:12px}
  .devices{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(min(100%,285px),1fr))}
  .device{background:var(--tint);padding:12px 16px;border-radius:14px;min-width:0;overflow-wrap:anywhere}
  .device .jump{font-size:16px}
  .jump :global(svg){color:var(--blue);width:15px}
  .device .switch,.device :global(.step button){background:#15213b;color:var(--sub);padding:0 12px}
  .device .switch[aria-pressed=true]{background:#4b3b34;color:#ffcf88}
  .device .switch:disabled,.device :global(.modes button[aria-pressed=true]:disabled){opacity:1}
  .device .lighting{margin:5px 0}
  .device :global(.row.climate){flex-direction:column;align-items:stretch;margin:8px 0;padding:0;border:0}
  .device :global(.modes){background:#15213b;padding:3px;border-radius:12px}
  .device :global(.modes button){flex:1;padding:0 4px;min-height:36px}
  .device :global(.climate .step){margin-left:0}
  .device :global(.step)::before{content:'Target';margin-right:auto;font-size:13px;color:var(--sub)}
  .device .pending{color:var(--blue);margin-left:8px}
  @container dashboard (max-width:525px){
    .filters{width:100%}
    .filters button{flex:1;padding:0 3px;font-size:12px;min-height:40px}
    .device{padding:10px 12px}
  }
</style>
