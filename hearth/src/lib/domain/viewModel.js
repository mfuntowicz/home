import {camera} from '../../house.js'
import {DEFAULT_COVER_PCT} from './fixtures.js'
import {energyTotals} from './reducer.js'
import {commandBlock} from './gateway.js'
import {
  LEVEL_INDEX_BY_ID,
  TOOL_BY_ID,
  ZONES_BY_LEVEL,
  legacyIndexForZoneId,
  isSolarZoneId,
  ZONE_IDS_BY_LEGACY_INDEX
} from './ids.js'
import {parisHour} from './time.js'

export const PLOT_UPPER_WH = 3000
export const PLOT_LOWER_WH = -1500
export const PLOT_ZERO_BASE_WH = 1500

export const kWh = (wh, decimals = 2) => wh == null ? '—' : (wh / 1000).toFixed(decimals)
export function flowValue(value, signedExport = false, decimals = 2) {
  if (value == null) return '—'
  const magnitude = kWh(Math.abs(value), decimals)
  return signedExport && Number(magnitude) > 0 ? '−' + magnitude : magnitude
}

export function buildEnergyView(domain) {
  const intervals = domain.energy.map((bucket, index) => ({
    id: bucket.id || 'energy.' + bucket.startUtc,
    startUtc: bucket.startUtc,
    endUtc: bucket.endUtc,
    startLabel: parisHour(bucket.startUtc),
    endLabel: parisHour(bucket.endUtc),
    importWh: bucket.importWh,
    solarWh: bucket.solarWh,
    // Export is negative exactly once in the UI view model.
    exportWh: -bucket.exportWh,
    consumedWh: bucket.importWh + bucket.solarWh - bucket.exportWh,
    complete: bucket.complete,
    stack: [bucket.importWh, bucket.importWh + bucket.solarWh, -bucket.exportWh],
    index
  }))
  return {intervals, totals: energyTotals(domain.energy), upperWh: PLOT_UPPER_WH, lowerWh: PLOT_LOWER_WH}
}

export function selectedEnergyInterval(energyView, startUtc) {
  return energyView.intervals.find(interval => interval.startUtc === startUtc)
    ?? energyView.intervals.find(interval => interval.startLabel === '12:00')
    ?? energyView.intervals[0]
    ?? null
}

export function bindingForZone(domain, zoneId) {
  return domain.bindingsByZone[zoneId] ?? {zoneId}
}

export function entitiesForZone(domain, zoneId) {
  const binding = bindingForZone(domain, zoneId)
  return {
    binding,
    light: binding.lightId ? domain.entities[binding.lightId] : null,
    cover: binding.coverId ? domain.entities[binding.coverId] : null,
    climate: binding.climateId ? domain.entities[binding.climateId] : null,
    sensor: binding.sensorId ? domain.entities[binding.sensorId] : null,
    solar: binding.solarId ? domain.entities[binding.solarId] : null
  }
}

export function brightnessForZone(domain, zoneId) {
  const value = domain.entities[domain.bindingsByZone[zoneId]?.lightId]?.reported.value
  return Number.isFinite(value?.brightnessPct) ? value.brightnessPct : 0
}

export function coverForZone(domain, zoneId) {
  const value = domain.entities[domain.bindingsByZone[zoneId]?.coverId]?.reported.value
  return Number.isFinite(value?.percentOpen) ? value.percentOpen : DEFAULT_COVER_PCT
}

export function climateForZone(domain, zoneId) {
  const {climate, binding} = entitiesForZone(domain, zoneId)
  const available = climate?.reported.quality === 'ok' || climate?.reported.quality === 'stale'
  return {
    entityId: binding.climateId ?? null,
    mode: available ? climate.reported.value?.mode : null,
    targetC: available ? climate.reported.value?.targetC : null,
    measuredC: available ? climate.reported.value?.measuredC ?? null : null,
    lockout: Boolean(climate?.reported.value?.lockout || climate?.capabilities.lockout),
    minC: climate?.capabilities?.targetC?.min ?? 14,
    maxC: climate?.capabilities?.targetC?.max ?? 26,
    stepC: climate?.capabilities?.targetC?.stepC ?? 0.5,
    revision: climate?.revision ?? 0,
    observedAt: climate?.reported.observedAt ?? null,
    quality: climate?.reported?.quality ?? 'missing'
  }
}

export function sensorForZone(domain, zoneId) {
  const reading = domain.entities[domain.bindingsByZone[zoneId]?.sensorId]?.reported
  const value = reading?.quality === 'ok' || reading?.quality === 'stale' ? reading.value : null
  return {
    temperatureC: value?.temperatureC ?? null,
    humidityPct: value?.humidityPct ?? null,
    observedAt: reading?.observedAt ?? null,
    quality: reading?.quality ?? 'missing'
  }
}

export function solarForZone(domain, zoneId = 'outside.solar') {
  const {solar, binding} = entitiesForZone(domain, zoneId)
  const quality = solar && (!domain.connected || domain.needsResync) ? 'stale' : solar?.reported?.quality ?? 'missing'
  return {
    entityId: binding.solarId ?? null,
    watts: quality === 'ok' ? solar.reported.value?.watts ?? null : null,
    observedAt: solar?.reported?.observedAt ?? null,
    quality
  }
}

export function countLitZones(domain) {
  let count = 0
  for (const binding of Object.values(domain.bindingsByZone)) {
    if (!binding.lightId) continue
    const value = domain.entities[binding.lightId]?.reported?.value
    if (value && (value.on === true || value.brightnessPct > 0)) count++
  }
  return count
}

export function currentWatts(domain, movie = false) {
  let lights = 0
  let heating = 0
  let cooling = 0
  for (const binding of Object.values(domain.bindingsByZone)) {
    lights += domain.entities[binding.lightId]?.reported.value?.brightnessPct ?? 0
    const mode = domain.entities[binding.climateId]?.reported.value?.mode
    if (mode === 'heat') heating++
    if (mode === 'cool') cooling++
  }
  return Math.round(310 + 0.12 * lights + 680 * heating + 520 * cooling + (movie ? 72 : 0))
}

export function climateAllowed(levelId) {
  return levelId === 'ground' || levelId === 'upstairs'
}

export function pinView(domain, ui, zoneId) {
  const zone = domain.zones[zoneId]
  const {light,climate} = entitiesForZone(domain,zoneId)
  const tool = TOOL_BY_ID[ui.tool]
  let reading
  let live = false
  let icon = null
  let actionLabel = tool.label
  let blocked
  if (isSolarZoneId(zoneId)) {
    const {watts} = solarForZone(domain, zoneId)
    reading = watts === null ? '—' : watts + ' W'
    icon = 'sun'
    actionLabel = 'Inspect solar generation'
  } else if (ui.tool === 'lights') {
    const brightness = light?.reported.value?.brightnessPct
    reading = brightness == null ? '—' : brightness ? brightness + '%' : 'Off'
    live = brightness > 0
    actionLabel = live ? 'Switch light off' : 'Switch light on'
    blocked = commandBlock(domain, light, 'light.set', {brightnessPct:live ? 0 : 100})
    icon = 'light'
  } else if (ui.tool === 'humidity') {
    reading = (sensorForZone(domain, zoneId).humidityPct ?? '—') + '%'
    icon = 'drop'
  } else if (ui.tool === 'heat' || ui.tool === 'cool') {
    const value = climate?.reported.value
    live = value?.mode === ui.tool
    reading = !value ? '—' : live ? value.targetC + '°' : 'Off'
    actionLabel = live ? 'Turn climate off' : 'Start ' + tool.label
    blocked = commandBlock(domain, climate, 'climate.set', {mode:live ? 'off' : ui.tool})
    icon = ui.tool === 'heat' ? 'flame' : 'snow'
  } else {
    reading = (sensorForZone(domain, zoneId).temperatureC ?? '—') + '°'
    const mode = climateForZone(domain, zoneId).mode
    if (mode === 'heat') icon = 'flame'
    if (mode === 'cool') icon = 'snow'
  }
  if (blocked) actionLabel = 'Inspect only · ' + blocked.replaceAll('_',' ')
  return {
    id: zoneId,
    name: zone?.displayName ?? zoneId,
    reading,
    live,
    icon,
    actionLabel,
    ariaLabel: (zone?.displayName ?? zoneId) + ' · ' + reading + ' · ' + actionLabel,
    dataTool: String(tool.code),
    dataLive: live ? 'yes' : 'no',
    selected: ui.selectedZoneId === zoneId
  }
}

// Renderer adapter: all numeric legacy indexing lives in this domain helper,
// never in Svelte components.
export function buildRendererHome(domain, ui) {
  const levels = []
  const open = []
  for (const zoneId of ZONE_IDS_BY_LEGACY_INDEX) {
    const index = legacyIndexForZoneId(zoneId)
    levels[index] = brightnessForZone(domain, zoneId)
    open[index] = coverForZone(domain, zoneId)
  }
  return {
    level: LEVEL_INDEX_BY_ID[ui.levelId],
    selected: legacyIndexForZoneId(ui.selectedZoneId),
    levels,
    open,
    movie: ui.movie
  }
}

export const GRID_ANCHOR = Object.freeze([2.8, 8.95, 0.95])

export function gridPinView(hasGrid, gridWatts) {
  if (!hasGrid) return null
  const known = typeof gridWatts === 'number' && Number.isFinite(gridWatts)
  const direction = !known ? 'unavailable' : gridWatts === 0 ? 'balanced' : gridWatts > 0 ? 'import' : 'export'
  const label = known ? `Grid ${direction} · ${Math.abs(gridWatts)} W` : 'Grid unavailable'
  return {
    id:'grid',
    grid:direction,
    name:'Grid',
    reading:label,
    live:known,
    icon:'grid',
    actionLabel:'Inspect solar and grid',
    ariaLabel:label + ' · Inspect solar and grid',
    title:label + ' · Inspect solar and grid',
    dataTool:'0',
    dataLive:known ? 'yes' : 'no',
    selected:false
  }
}

export function layoutZonePins(zones, levelId, pose, modelWidth, options = {}) {
  const includeGrid = options.hasGrid === true && levelId === 'outside'
  const width = Math.max(1, modelWidth)
  const height = width / 1.23
  const project = camera(pose.angle, pose.plan, LEVEL_INDEX_BY_ID[levelId]).project
  const projectPoint = (id, anchor, half) => {
    const [u, v] = project(anchor)
    const sourceX = (0.5 + (u - 0.5) * pose.zoom) * width
    const sourceY = (0.5 + (v - 0.5) * pose.zoom) * height
    return {id, x:sourceX, y:sourceY - 17, sourceX, sourceY, half}
  }
  const points = ZONES_BY_LEVEL[levelId].map(zoneId => {
    const anchor = zones[zoneId]?.anchor
    return anchor ? projectPoint(zoneId, anchor, isSolarZoneId(zoneId) ? 40 : 35) : null
  }).filter(Boolean)
  // Reserve the entire directional label even for a six-digit watt reading.
  if (includeGrid) points.push({...projectPoint('grid', GRID_ANCHOR, 88), kind:'grid'})
  // One shared overlap pass per pose, matching the reference placement rules.
  for (let pass = 0; pass < 16; pass++) {
    let moved = false
    for (let index = 0; index < points.length; index++) {
      const a = points[index]
      for (let j = index + 1; j < points.length; j++) {
        const b = points[j]
        const dx = a.x - b.x
        const dy = a.y - b.y
        const tx = a.half + b.half + 3 - Math.abs(dx)
        const ty = 47 - Math.abs(dy)
        if (tx <= 0 || ty <= 0) continue
        moved = true
        if (tx < ty) {
          const distance = (dx >= 0 ? 1 : -1) * tx * 0.52
          a.x += distance
          b.x -= distance
        } else {
          const distance = (dy >= 0 ? 1 : -1) * ty * 0.52
          a.y += distance
          b.y -= distance
        }
      }
      const x = Math.min(width - a.half, Math.max(a.half, a.x))
      const y = Math.min(height - 23, Math.max(23, a.y))
      if (x !== a.x || y !== a.y) moved = true
      a.x = x
      a.y = y
    }
    if (!moved) break
  }
  // At maximum zoom several sources can clamp to the same edge. Lay their
  // native buttons out as a compact grid instead of stacking hit targets.
  if (points.some((a,i) => points.some((b,j) => i < j &&
      Math.abs(a.x-b.x) < a.half+b.half && Math.abs(a.y-b.y) < 44))) {
    const columns = includeGrid
      ? Math.max(1, Math.min(points.length, Math.floor(width / (Math.max(...points.map(point => point.half)) * 2 + 8))))
      : Math.max(1, Math.min(points.length, Math.floor(width / 82)))
    const rows = Math.ceil(points.length/columns)
    for (const [i,p] of points.entries()) {
      p.x = width * ((i % columns)+0.5) / columns
      p.y = height/2 + (Math.floor(i/columns)-(rows-1)/2)*48
    }
  }
  return points.map(point => {
    const dx = point.sourceX - point.x
    const dy = point.sourceY - point.y
    return {
      ...point,
      style: 'left:' + point.x / width * 100 + '%;top:' + point.y / height * 100 + '%;--len:'
        + Math.hypot(dx, dy) + 'px;--ang:' + Math.atan2(dy, dx) + 'rad'
    }
  })
}
