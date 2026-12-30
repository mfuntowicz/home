<script>
  import {Thermometer, Droplets, Sun} from '@lucide/svelte'
  import LightControl from './LightControl.svelte'
  import CoverControl from './CoverControl.svelte'
  import ClimateControl from './ClimateControl.svelte'
  import SolarInspector from './SolarInspector.svelte'
  import {isSolarZoneId, ZONES_BY_LEVEL} from '../domain/ids.js'
  import {commandBlock} from '../domain/gateway.js'
  import {readingAge} from '../domain/time.js'
  import {
    climateAllowed,
    climateForZone,
    entitiesForZone,
    sensorForZone,
    solarForZone
  } from '../domain/viewModel.js'

  let {
    domain,
    ui,
    now,
    pending = '',
    gridWatts = null,
    onSelectZone,
    onBrightness,
    onCover,
    onStopCover,
    onClimateMode,
    onTarget,
    onToggleLight
  } = $props()

  const zoneIds = $derived(ZONES_BY_LEVEL[ui.levelId])
  const related = $derived(entitiesForZone(domain, ui.selectedZoneId))
  const sensor = $derived(sensorForZone(domain, ui.selectedZoneId))
  const climate = $derived(climateForZone(domain, ui.selectedZoneId))
  const solar = $derived(solarForZone(domain, ui.selectedZoneId))
  const lightBlock = $derived(commandBlock(domain,related.light,'light.set'))
  const coverBlock = $derived(commandBlock(domain,related.cover,'cover.set'))
  const climateBlock = $derived(commandBlock(domain,related.climate,'climate.set',{mode:'off'}))
  const allowed = $derived(climateAllowed(ui.levelId))
  const isSolar = $derived(isSolarZoneId(ui.selectedZoneId))
  const reading = $derived(isSolar ? solar : sensor)
  const quality = $derived(reading.quality === 'ok' && (!domain.connected || domain.needsResync) ? 'stale' : reading.quality)
</script>

<div class="controls">
  <div class="row">
    <label class="picker">
      <select aria-label="Selected zone" value={ui.selectedZoneId} onchange={event => onSelectZone?.(event.currentTarget.value)}>
        {#each zoneIds as zoneId (zoneId)}
          <option value={zoneId}>{domain.zones[zoneId]?.displayName ?? zoneId}</option>
        {/each}
      </select>
    </label>
    {#if !isSolar}
      <span class="roomstats" title={sensor.observedAt ? 'Observed ' + sensor.observedAt : 'Observation time unavailable'}>
        <Thermometer /> {sensor.temperatureC ?? '—'}°C <Droplets /> {sensor.humidityPct ?? '—'}% RH
      </span>
    {:else}
      <span class="roomstats"><Sun /> {solar.watts === null ? 'Generation unavailable' : solar.watts + ' W now'}</span>
    {/if}
    <small>{reading.observedAt && (quality === 'ok' || quality === 'stale') ? readingAge(reading.observedAt,now) : 'No observation'}{quality === 'ok' ? '' : ' · ' + quality}</small>
    {#if pending}<small class="pending" aria-live="polite">{pending}</small>{/if}
  </div>

  {#if isSolar}
    <SolarInspector {domain} {gridWatts} {onToggleLight} />
  {:else}
    <div class="adjust">
      {#if related.light?.reported.value && !['missing','error'].includes(related.light.reported.quality)}
        {#key related.light.id}
          <LightControl
            brightnessPct={related.light.reported.value.brightnessPct}
            bounds={related.light.capabilities.brightnessPct}
            disabled={Boolean(lightBlock)}
            onCommit={value => onBrightness?.(ui.selectedZoneId, value)}
          />
        {/key}
      {:else}
        <small class="unavailable">Light unavailable</small>
      {/if}
      {#if allowed && related.cover?.reported.value && !['missing','error'].includes(related.cover.reported.quality)}
        {#key related.cover.id}
          <CoverControl
            percentOpen={related.cover.reported.value.percentOpen}
            bounds={related.cover.capabilities.percentOpen}
            disabled={Boolean(coverBlock)}
            moving={related.cover.reported.value.moving}
            supportsStop={related.cover.capabilities.stop}
            onCommit={value => onCover?.(ui.selectedZoneId, value)}
            onStop={() => onStopCover?.(ui.selectedZoneId)}
          />
        {/key}
      {:else if allowed}
        <small class="unavailable">Blinds unavailable</small>
      {/if}
    </div>
    {#if allowed && related.climate && climate.targetC != null}
      <ClimateControl
        mode={climate.mode}
        targetC={climate.targetC}
        measuredC={climate.measuredC}
        minC={climate.minC}
        maxC={climate.maxC}
        stepC={climate.stepC}
        lockout={climate.lockout}
        supported={related.climate.capabilities.modes}
        disabled={Boolean(climateBlock)}
        onSetMode={mode => onClimateMode?.(ui.selectedZoneId, mode)}
        onAdjustTarget={delta => onTarget?.(ui.selectedZoneId, delta)}
      />
      {#if climate.lockout}<small class="unavailable">Climate locked · Off only</small>{/if}
    {:else if allowed}
      <small class="unavailable">Climate unavailable</small>
    {/if}
    {#if !domain.writable}
      <small class="unavailable">{domain.connected ? 'Inspect only · live read-only' : 'Inspect only · waiting for the home connection'}</small>
    {:else if [related.light,related.cover,related.climate].some(entity => entity?.reported.quality === 'stale')}
      <small class="unavailable">Stale device readings · affected controls disabled</small>
    {/if}
  {/if}
</div>

<style>
  .pending{font-size:12px;color:var(--blue);margin-left:auto}
</style>
