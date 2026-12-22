// Read-only live gateway for the private Home Space relay.
// The Space exposes the filtered Ventuno replica at /v1/snapshot and /v1/events.
// Hearth keeps its existing component/reducer boundary by translating that
// projection into the stable Hearth snapshot and entity-reported delta contract.

import {createFixtureSnapshot} from './fixtures.js'
import {assertHomeGateway} from './gateway.js'
import {
  SOLAR_ENTITY_ID,
  ZONE_IDS_BY_LEGACY_INDEX,
  climateEntityId,
  coverEntityId,
  isSolarZoneId,
  lightEntityId,
  sensorEntityId
} from './ids.js'

const ZONE_ALIASES = [
  ['outside.solar', ['solar', 'pv', 'panneau', 'photovolta', 'soleil']],
  ['outside.garden', ['garden', 'jardin', 'yard', 'outdoor', 'exterieur']],
  ['outside.porch', ['porch', 'porche', 'veranda', 'terrasse', 'terrace', 'balcon', 'balcony']],
  ['ground.living', ['living', 'salon', 'sejour', 'lounge', 'familyroom']],
  ['ground.dining', ['dining', 'salleamanger', 'sallemanger', 'refectoire']],
  ['ground.kitchen', ['kitchen', 'cuisine']],
  ['ground.entrance', ['entrance', 'entree', 'hall', 'foyer', 'couloir', 'corridor']],
  ['upstairs.bathroom', ['bathroom', 'salledebain', 'sdb', 'toilet', 'toilettes', 'wc']],
  ['upstairs.ch3', ['bedroom', 'chambre', 'masterbedroom', 'chambreparentale']],
  ['upstairs.ch4', ['office', 'bureau', 'study', 'guestroom', 'chambreinvite']],
  ['basement.cave1', ['basement', 'cellar', 'cave', 'garage', 'soussol', 'laundry', 'buanderie']],
  ['basement.cave2', ['cave2', 'storage', 'stockage', 'atelier', 'workshop']],
  ['ground.ch1', ['ch1', 'piece1', 'room1']],
  ['ground.ch2', ['ch2', 'piece2', 'room2']]
]

const QUALITY_RANK = {ok: 0, stale: 1, missing: 2, error: 3}

function normalizeText(value) {
  return String(value ?? '').normalize('NFD').replace(/[\u0300-\u036f]/g, '')
    .toLowerCase().replace(/[^a-z0-9]+/g, '')
}

function zoneMatch(value) {
  const key = normalizeText(value)
  if (!key) return null
  for (const [zoneId] of ZONE_ALIASES) {
    if (normalizeText(zoneId) === key || normalizeText(zoneId.split('.')[1]) === key) return zoneId
  }
  for (const [zoneId, aliases] of ZONE_ALIASES) {
    if (aliases.some(alias => alias.length >= 3 && key.includes(alias))) return zoneId
  }
  return null
}

function clamp(value, min, max) {
  return Math.min(max, Math.max(min, value))
}

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function mapQuality(raw) {
  switch (raw) {
    case 'confirmed':
    case 'estimated':
      return 'ok'
    case 'restored':
    case 'assumed':
    case 'stale':
      return 'stale'
    case 'unavailable':
      return 'error'
    default:
      return 'missing'
  }
}

function worstQuality(qualities) {
  let result = 'ok'
  for (const quality of qualities) {
    if ((QUALITY_RANK[quality] ?? 2) > (QUALITY_RANK[result] ?? 0)) result = quality
  }
  return result
}

function isoFromMs(ms, fallback) {
  if (typeof ms === 'number' && Number.isFinite(ms)) {
    const date = new Date(ms)
    if (Number.isFinite(date.getTime())) return date.toISOString()
  }
  return fallback
}

function isoFromObservation(observation, fallback) {
  return isoFromMs(observation?.observed_utc_ms, fallback)
}

function latestObservationTime(observations, fallback) {
  let latest = -Infinity
  for (const observation of observations) {
    if (typeof observation?.observed_utc_ms === 'number' && Number.isFinite(observation.observed_utc_ms)) {
      latest = Math.max(latest, observation.observed_utc_ms)
    }
  }
  return isoFromMs(latest, fallback)
}

function safeRevision(value, fallback = 0) {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return value
  if (typeof value === 'string' && /^\d+$/.test(value)) {
    const number = Number(value)
    if (Number.isSafeInteger(number)) return number
  }
  return fallback
}

function observationRevision(observations) {
  return observations.reduce((max, observation) => Math.max(max, safeRevision(observation?.revision, 0)), 0)
}

function numericValue(observation) {
  return observation && typeof observation.value === 'number' && Number.isFinite(observation.value)
    ? observation.value
    : null
}

function celsiusFrom(observation, descriptor) {
  const value = numericValue(observation)
  if (value === null) return null
  const unit = String(descriptor?.unit ?? '').toLowerCase()
  if (unit.includes('tenths') || unit.includes('celsius_tenths')) return value / 10
  return value
}

function targetBounds(descriptor) {
  if (!descriptor) return {min: 14, max: 26}
  const unit = String(descriptor.unit ?? '').toLowerCase()
  const scale = unit.includes('tenths') || unit.includes('celsius_tenths') ? 0.1 : 1
  const rawMin = typeof descriptor.min === 'number' ? descriptor.min * scale : 14
  const rawMax = typeof descriptor.max === 'number' ? descriptor.max * scale : 26
  const min = clamp(Math.min(rawMin, rawMax), -40, 80)
  const max = clamp(Math.max(rawMin, rawMax), -40, 80)
  return {min, max: Math.max(min, max)}
}

function percentBounds(descriptor) {
  if (!descriptor) return {min: 0, max: 100}
  const rawMin = typeof descriptor.min === 'number' ? descriptor.min : 0
  const rawMax = typeof descriptor.max === 'number' ? descriptor.max : 100
  return {
    min: clamp(Math.min(rawMin, rawMax), 0, 100),
    max: clamp(Math.max(rawMin, rawMax), 0, 100)
  }
}

function climateMode(value) {
  const raw = typeof value === 'string' ? value.toLowerCase() : ''
  if (raw === 'heat' || raw === 'heating' || raw === 'heat_cool' || raw === 'auto') return 'heat'
  if (raw === 'cool' || raw === 'cooling') return 'cool'
  return 'off'
}

function climateModes(modeDescriptor, activeMode) {
  const modes = new Set(['off'])
  const declared = Array.isArray(modeDescriptor?.enum_values) ? modeDescriptor.enum_values : []
  for (const value of declared) modes.add(climateMode(value))
  modes.add(activeMode)
  return ['off', 'heat', 'cool'].filter(mode => modes.has(mode))
}

function cloneLive(raw) {
  if (!isRecord(raw) || !Array.isArray(raw.areas) || !Array.isArray(raw.devices) ||
      !Array.isArray(raw.descriptors) || !Array.isArray(raw.observations)) {
    throw new Error('invalid Space snapshot')
  }
  return {
    epoch: typeof raw.epoch === 'string' && raw.epoch ? raw.epoch : 'live',
    revision: typeof raw.revision === 'string' ? raw.revision : String(raw.revision ?? '0'),
    areas: raw.areas.map(area => ({...area})),
    devices: raw.devices.map(device => ({...device})),
    descriptors: raw.descriptors.map(descriptor => ({...descriptor})),
    observations: raw.observations.map(observation => ({...observation}))
  }
}

function indexLive(live) {
  const areas = new Map(live.areas.map(area => [area.id, area]))
  const devices = new Map(live.devices.map(device => [device.id, device]))
  const byDevice = new Map()
  for (const descriptor of live.descriptors) {
    if (!byDevice.has(descriptor.device_id)) byDevice.set(descriptor.device_id, [])
    byDevice.get(descriptor.device_id).push(descriptor)
  }
  const observations = new Map(live.observations.map(observation => [observation.target, observation]))
  return {areas, devices, byDevice, observations}
}

function describeDevice(device, descriptors) {
  const first = kind => descriptors.find(descriptor => descriptor.kind === kind)
  const brightness = first('brightness')
  const power = first('power')
  const cover = first('cover_position')
  const mode = first('climate_mode')
  const target = first('target_temperature')
  const temperature = first('temperature')
  const humidity = first('humidity')
  const powerRead = first('power_draw') ?? first('power_flow')
  const energy = first('energy') ?? first('energy_returned')
  if (brightness || power) return {kind: 'light', brightness, power}
  if (cover) return {kind: 'cover', cover}
  if (mode || target) return {kind: 'climate', mode, target, temperature}
  if (temperature || humidity) return {kind: 'sensor', temperature, humidity}
  if (powerRead || energy) return {kind: 'solar', power: powerRead, energy}
  return null
}

function betterCandidate(candidate, current) {
  if (!current) return true
  if (candidate.device.available !== current.device.available) return candidate.device.available
  return String(candidate.device.id) < String(current.device.id)
}

function observationFor(index, descriptor, deviceId) {
  if (!descriptor) return null
  const observation = index.observations.get(descriptor.target)
  if (!observation) return null
  if (observation.device_id !== undefined && observation.device_id !== deviceId) return null
  return observation
}

function reportedFor(observation, fallback, qualityOverride, value) {
  const quality = qualityOverride ?? mapQuality(observation?.quality)
  return {
    value: quality === 'error' || quality === 'missing' ? null : value,
    observedAt: isoFromObservation(observation, fallback),
    quality
  }
}

function buildLight(candidate, index, id, zoneId, nowIso) {
  const {device, brightness, power} = candidate
  const brightnessObs = observationFor(index, brightness, device.id)
  const powerObs = observationFor(index, power, device.id)
  const brightnessValue = numericValue(brightnessObs)
  const powerBool = typeof powerObs?.value === 'boolean' ? powerObs.value : null
  const hasValue = device.available !== false && (brightnessValue !== null || powerBool !== null || numericValue(powerObs) !== null)
  const brightnessPct = brightnessValue !== null
    ? clamp(brightnessValue, 0, 100)
    : powerBool !== null
      ? (powerBool ? 100 : 0)
      : numericValue(powerObs) !== null ? clamp(numericValue(powerObs), 0, 100) : 0
  const selected = brightnessValue !== null ? brightnessObs : powerObs
  const quality = device.available === false
    ? 'error'
    : hasValue ? mapQuality(selected?.quality) : 'missing'
  const reported = reportedFor(selected, nowIso, quality, hasValue ? {brightnessPct, on: brightnessPct > 0} : null)
  const bounds = percentBounds(brightness)
  const revision = observationRevision([brightnessObs, powerObs])
  return {
    id, kind: 'light', zoneId,
    revision,
    capabilities: {onOff: true, brightnessPct: bounds},
    reported
  }
}

function buildCover(candidate, index, id, zoneId, nowIso) {
  const {device, cover} = candidate
  const observation = observationFor(index, cover, device.id)
  const raw = numericValue(observation)
  const hasValue = device.available !== false && raw !== null
  const percentOpen = raw === null ? 0 : clamp(raw, 0, 100)
  const quality = device.available === false ? 'error' : hasValue ? mapQuality(observation?.quality) : 'missing'
  return {
    id, kind: 'cover', zoneId,
    revision: observationRevision([observation]),
    capabilities: {percentOpen: percentBounds(cover), stop: false},
    reported: reportedFor(observation, nowIso, quality, hasValue ? {percentOpen, moving: false} : null)
  }
}

function buildClimate(candidate, index, id, zoneId, nowIso) {
  const {device, mode, target, temperature} = candidate
  const modeObs = observationFor(index, mode, device.id)
  const targetObs = observationFor(index, target, device.id)
  const tempObs = observationFor(index, temperature, device.id)
  const activeMode = climateMode(modeObs?.value)
  const bounds = targetBounds(target)
  const targetC = clamp(celsiusFrom(targetObs, target) ?? 20, bounds.min, bounds.max)
  const measuredC = celsiusFrom(tempObs, temperature)
  const hasValue = device.available !== false && Boolean(modeObs || targetObs)
  const quality = device.available === false
    ? 'error'
    : hasValue ? worstQuality([mapQuality(modeObs?.quality), mapQuality(targetObs?.quality)].filter((_, i) => (i === 0 ? Boolean(modeObs) : Boolean(targetObs)))) : 'missing'
  const rawStep = typeof target?.step === 'number' ? target.step : 5
  const unit = String(target?.unit ?? '').toLowerCase()
  const stepC = Math.max(0.01, (unit.includes('tenths') || unit.includes('celsius_tenths') ? rawStep / 10 : 0.5))
  return {
    id, kind: 'climate', zoneId,
    revision: observationRevision([modeObs, targetObs, tempObs]),
    capabilities: {modes: climateModes(mode, activeMode), targetC: {...bounds, stepC}, lockout: false},
    reported: reportedFor(modeObs ?? targetObs, nowIso, quality, hasValue ? {
      mode: activeMode,
      targetC,
      ...(measuredC !== null ? {measuredC} : {}),
      lockout: false
    } : null)
  }
}

function buildSensor(candidate, index, id, zoneId, nowIso) {
  const {device, temperature, humidity} = candidate
  const tempObs = observationFor(index, temperature, device.id)
  const humObs = observationFor(index, humidity, device.id)
  const temperatureC = celsiusFrom(tempObs, temperature)
  const humidityPct = numericValue(humObs)
  const hasValue = device.available !== false && (temperatureC !== null || humidityPct !== null)
  const qualities = []
  if (tempObs && temperatureC !== null) qualities.push(mapQuality(tempObs.quality))
  if (humObs && humidityPct !== null) qualities.push(mapQuality(humObs.quality))
  const quality = device.available === false ? 'error' : hasValue ? worstQuality(qualities) : 'missing'
  const reference = temperatureC !== null ? tempObs : humObs
  return {
    id, kind: 'sensor', zoneId,
    revision: observationRevision([tempObs, humObs]),
    capabilities: {readOnly: true},
    reported: reportedFor(reference, nowIso, quality, hasValue ? {
      temperatureC: temperatureC ?? null,
      humidityPct: humidityPct === null ? null : clamp(humidityPct, 0, 100)
    } : null),
    reading: {temperatureC, humidityPct, observedAt: isoFromObservation(reference, nowIso), quality}
  }
}

function buildSolar(candidate, index, id, zoneId, nowIso) {
  const {device, power, energy} = candidate
  const powerObs = observationFor(index, power, device.id)
  const energyObs = observationFor(index, energy, device.id)
  const rawWatts = numericValue(powerObs)
  const generatedWh = numericValue(energyObs)
  const hasValue = device.available !== false && rawWatts !== null
  const watts = rawWatts === null ? 0 : Math.max(0, rawWatts)
  const quality = device.available === false ? 'error' : hasValue ? mapQuality(powerObs?.quality) : 'missing'
  return {
    id, kind: 'solar', zoneId,
    revision: observationRevision([powerObs, energyObs]),
    capabilities: {readOnly: true},
    reported: reportedFor(powerObs, nowIso, quality, hasValue ? {
      watts,
      ...(generatedWh !== null && generatedWh >= 0 ? {generatedWh} : {})
    } : null)
  }
}

export function mapLiveSnapshot(raw, {now = () => new Date()} = {}) {
  const live = cloneLive(raw)
  const nowDate = now()
  const nowIso = Number.isFinite(nowDate.getTime()) ? nowDate.toISOString() : new Date().toISOString()
  const index = indexLive(live)
  const base = createFixtureSnapshot({now: nowIso})
  const zones = Object.fromEntries(ZONE_IDS_BY_LEGACY_INDEX.map(zoneId => [zoneId, {
    ...base.zones[zoneId],
    reading: {value: {temperatureC: null, humidityPct: null}, observedAt: nowIso, quality: 'missing'}
  }]))
  const bindingsByZone = Object.fromEntries(ZONE_IDS_BY_LEGACY_INDEX.map(zoneId => [zoneId, {zoneId}]))
  const selected = new Map()
  let unmappedCount = 0

  for (const device of index.devices.values()) {
    const descriptors = index.byDevice.get(device.id) ?? []
    if (!descriptors.length) continue
    const described = describeDevice(device, descriptors)
    if (!described) continue
    const area = device.area_id ? index.areas.get(device.area_id) : null
    let zoneId = zoneMatch(area?.name) ?? zoneMatch(area?.id) ?? zoneMatch(device.name) ?? zoneMatch(device.id)
    if (described.kind === 'solar') {
      zoneId = 'outside.solar'
    } else if (zoneId === 'outside.solar') {
      continue
    }
    if (!zoneId) {
      unmappedCount++
      continue
    }
    const candidate = {device, ...described}
    const zone = selected.get(zoneId) ?? {}
    if (betterCandidate(candidate, zone[described.kind])) {
      zone[described.kind] = candidate
      selected.set(zoneId, zone)
    }
    if (described.kind === 'climate' && described.temperature) {
      const sensor = {device, kind: 'sensor', temperature: described.temperature, humidity: null}
      if (betterCandidate(sensor, zone.sensor)) {
        zone.sensor = sensor
        selected.set(zoneId, zone)
      }
    }
  }

  const entities = {}
  for (const [zoneId, roles] of selected) {
    const add = (entity) => {
      if (!entity) return
      entities[entity.id] = entity
      bindingsByZone[zoneId][entity.kind + 'Id'] = entity.id
    }
    if (roles.light) add(buildLight(roles.light, index, lightEntityId(zoneId), zoneId, nowIso))
    if (roles.cover) add(buildCover(roles.cover, index, coverEntityId(zoneId), zoneId, nowIso))
    if (roles.climate) add(buildClimate(roles.climate, index, climateEntityId(zoneId), zoneId, nowIso))
    if (roles.sensor) {
      const sensor = buildSensor(roles.sensor, index, sensorEntityId(zoneId), zoneId, nowIso)
      add(sensor)
      if (sensor.reading && sensor.reading.quality !== 'missing') {
        zones[zoneId].reading = {
          value: {
            temperatureC: sensor.reading.temperatureC ?? null,
            humidityPct: sensor.reading.humidityPct ?? null
          },
          observedAt: sensor.reading.observedAt,
          quality: sensor.reading.quality
        }
      }
    }
    if (roles.solar && zoneId === 'outside.solar') {
      add(buildSolar(roles.solar, index, SOLAR_ENTITY_ID, zoneId, nowIso))
    }
  }

  for (const zoneId of ZONE_IDS_BY_LEGACY_INDEX) {
    if (!bindingsByZone[zoneId]) bindingsByZone[zoneId] = {zoneId}
  }

  const mappedZones = new Set(Object.values(entities).map(entity => entity.zoneId)).size
  const mappedText = [
    `Ventuno live · ${Object.keys(entities).length} mapped signals · ${mappedZones}/${ZONE_IDS_BY_LEGACY_INDEX.length} rooms`,
    unmappedCount ? `${unmappedCount} unmapped devices` : null
  ].filter(Boolean).join(' · ')

  return {
    v: 1,
    cursor: {epoch: String(live.epoch).slice(0, 128) || 'live', seq: 0},
    serverTime: latestObservationTime(live.observations, nowIso),
    timeZone: 'Europe/Paris',
    modelVersion: ('ventuno-' + (live.epoch || 'live')).slice(0, 128),
    zones,
    entities,
    bindingsByZone,
    energy: [],
    forecast: [],
    events: {},
    tasks: {},
    notices: {
      'notice.live': {
        id: 'notice.live',
        text: mappedText.slice(0, 512),
        order: 1,
        severity: 'info',
        read: false
      }
    },
    suggestions: {},
    scenes: {},
    connected: true,
    writable: false
  }
}

function parseSseBlock(block) {
  let id = null
  let event = ''
  const data = []
  for (const line of block.replaceAll('\r', '').split('\n')) {
    if (!line || line.startsWith(':')) continue
    const separator = line.indexOf(':')
    const field = separator === -1 ? line : line.slice(0, separator)
    const raw = separator === -1 ? '' : line.slice(separator + 1)
    const value = raw.startsWith(' ') ? raw.slice(1) : raw
    if (field === 'id') id = value
    else if (field === 'event') event = value
    else if (field === 'data') data.push(value)
  }
  if (!data.length) return null
  return {id, event, data: data.join('\n')}
}

function wait(ms, signal) {
  return new Promise(resolve => {
    if (signal.aborted) return resolve()
    const timer = setTimeout(done, ms)
    function done() {
      clearTimeout(timer)
      signal.removeEventListener('abort', onAbort)
      resolve()
    }
    function onAbort() {
      done()
    }
    signal.addEventListener('abort', onAbort, {once: true})
  })
}

export function createSpaceGateway({
  fetch: fetchImpl = globalThis.fetch?.bind(globalThis),
  now = () => new Date(),
  baseUrl = ''
} = {}) {
  if (typeof fetchImpl !== 'function') throw new TypeError('Space gateway requires fetch')
  let cached = null
  let liveState = null
  let mapped = null
  const revisions = new Map()
  let seq = 0

  function url(path) {
    return `${baseUrl}${path}`
  }

  async function probe() {
    let response
    try {
      response = await fetchImpl(url('/v1/session'), {
        credentials: 'same-origin',
        mode: 'same-origin',
        redirect: 'error',
        cache: 'no-store',
        headers: {Accept: 'application/json'}
      })
    } catch {
      return 'fixture'
    }
    const contentType = (response.headers.get('content-type') ?? '').toLowerCase()
    if (!contentType.startsWith('application/json')) return 'fixture'
    if (response.status === 401) return 'auth'
    if (!response.ok) return 'fixture'
    try {
      const body = await response.json()
      return body && Array.isArray(body.features) ? 'live' : 'fixture'
    } catch {
      return 'fixture'
    }
  }

  async function snapshot(signal) {
    const response = await fetchImpl(url('/v1/snapshot'), {
      credentials: 'same-origin',
      mode: 'same-origin',
      redirect: 'error',
      cache: 'no-store',
      headers: {Accept: 'application/json'},
      signal
    })
    if (!response.ok) {
      const error = new Error('Ventuno snapshot unavailable')
      error.status = response.status
      throw error
    }
    liveState = cloneLive(await response.json())
    cached = mapLiveSnapshot(liveState, {now})
    mapped = cached
    seq = 0
    revisions.clear()
    for (const [id, entity] of Object.entries(cached.entities)) revisions.set(id, entity.revision)
    return cached
  }

  function updateAvailability(deviceId, available) {
    if (!liveState) return
    const device = liveState.devices.find(item => item.id === deviceId)
    if (device) device.available = Boolean(available)
  }

  function emitChanges(onDelta, onGap) {
    if (!liveState || !mapped) return null
    const next = mapLiveSnapshot(liveState, {now})
    const oldIds = Object.keys(mapped.entities).sort()
    const newIds = Object.keys(next.entities).sort()
    if (oldIds.length !== newIds.length || oldIds.some((id, index) => id !== newIds[index])) {
      return 'gap'
    }
    const changed = []
    for (const id of newIds) {
      const before = mapped.entities[id]
      const after = next.entities[id]
      if (before.reported.quality !== after.reported.quality ||
          before.reported.observedAt !== after.reported.observedAt ||
          JSON.stringify(before.reported.value) !== JSON.stringify(after.reported.value)) {
        changed.push([id, after])
      }
    }
    mapped = next
    cached = next
    const at = (() => {
      const date = now()
      return Number.isFinite(date.getTime()) ? date.toISOString() : new Date().toISOString()
    })()
    for (const [id, entity] of changed) {
      const revision = (revisions.get(id) ?? entity.revision) + 1
      revisions.set(id, revision)
      next.entities[id] = {...entity, revision}
      const {value, observedAt, quality} = entity.reported
      const payload = value && typeof value === 'object'
        ? {...value, observedAt, quality}
        : {observedAt, quality}
      onDelta?.({
        v: 1,
        epoch: mapped.cursor.epoch,
        seq: ++seq,
        kind: 'entity.reported',
        id,
        revision,
        at,
        payload
      })
    }
    return null
  }

  function handleEvent(message) {
    if (!message?.data) return null
    let data
    try {
      data = JSON.parse(message.data)
    } catch {
      return null
    }
    if (!isRecord(data)) return null
    if (message.event === 'resync' || data.type === 'resync') return 'gap'
    if (data.type === 'command_result') return null
    const changes = data.type === 'delta' && Array.isArray(data.changes) ? data.changes : []
    if (data.type === 'availability' && typeof data.device_id === 'string') {
      updateAvailability(data.device_id, data.available)
      return 'changed'
    }
    if (!changes.length) return null
    let changed = false
    for (const change of changes) {
      if (!isRecord(change)) continue
      if (change.type === 'observation' && typeof change.target === 'string') {
        const observation = {...change, device_id: change.device_id}
        delete observation.type
        if (liveState) {
          liveState.observations = liveState.observations.filter(item => item.target !== observation.target)
          liveState.observations.push(observation)
          changed = true
        }
      } else if (change.type === 'availability' && typeof change.device_id === 'string') {
        updateAvailability(change.device_id, change.available)
        changed = true
      }
    }
    return changed ? 'changed' : null
  }

  function subscribe(after, onDelta, onGap) {
    if (!liveState || !mapped) {
      onGap?.()
      return () => {}
    }
    const controller = new AbortController()
    let closed = false
    let lastEventId = null
    let attempt = 0
    seq = after?.seq ?? 0

    const run = async () => {
      while (!closed) {
        try {
          const headers = {Accept: 'text/event-stream'}
          if (lastEventId) headers['Last-Event-ID'] = lastEventId
          const response = await fetchImpl(url('/v1/events'), {
            credentials: 'same-origin',
            mode: 'same-origin',
            redirect: 'error',
            cache: 'no-store',
            headers,
            signal: controller.signal
          })
          if (response.status === 401) {
            closed = true
            onGap?.()
            return
          }
          if (!response.ok || !response.body) throw new Error('event stream unavailable')
          const contentType = (response.headers.get('content-type') ?? '').toLowerCase()
          if (!contentType.startsWith('text/event-stream')) throw new Error('invalid event stream')
          attempt = 0
          const reader = response.body.getReader()
          const decoder = new TextDecoder('utf-8')
          let buffer = ''
          let gap = false
          while (!closed) {
            const {value, done} = await reader.read()
            if (done) break
            if (value?.length) buffer += decoder.decode(value, {stream: true})
            let boundary
            while ((boundary = buffer.indexOf('\n\n')) !== -1) {
              const block = buffer.slice(0, boundary)
              buffer = buffer.slice(boundary + 2)
              const message = parseSseBlock(block)
              if (message?.id) lastEventId = message.id
              const result = handleEvent(message)
              if (result === 'gap') {
                gap = true
                break
              }
              if (result === 'changed') {
                const outcome = emitChanges(onDelta, onGap)
                if (outcome === 'gap') {
                  gap = true
                  break
                }
              }
            }
            if (gap) break
          }
          if (closed) return
          if (gap) {
            onGap?.()
            return
          }
        } catch {
          if (closed) return
        }
        if (closed) return
        attempt++
        if (attempt > 4) {
          onGap?.()
          return
        }
        await wait(Math.min(30000, 500 * 2 ** (attempt - 1)), controller.signal)
      }
    }
    void run()
    return () => {
      closed = true
      controller.abort()
    }
  }

  const gateway = {
    kind: 'live',
    probe,
    snapshot,
    subscribe,
    async submit() {
      throw new Error('Remote control is read-only in this Space preview')
    },
    async status() {
      throw new Error('Remote control is read-only in this Space preview')
    },
    getSnapshotSync() {
      return cached
    },
    currentTime() {
      return now().getTime()
    }
  }
  return Object.assign(assertHomeGateway(gateway), {probe, getSnapshotSync: () => cached})
}
