import {zones as legacyZones, energy as legacyEnergy, forecastDays as legacyForecastDays} from '../../house.js'
import {
  BINDINGS_BY_ZONE,
  ENTITY_DEFS,
  LEVEL_ID_BY_INDEX,
  SCENE_DEFS,
  ZONE_IDS_BY_LEGACY_INDEX,
  ZONE_LEVEL_BY_ID,
  isSolarZoneId,
  legacyIndexForZoneId
} from './ids.js'

export const DEFAULT_FIXTURE_INSTANT = '2026-12-22T14:45:00Z'
export const FIXTURE_EPOCH = 'fixture-e1'
export const INITIAL_BRIGHTNESS = Object.freeze([85, 70, 80, 0, 0, 45, 0, 0, 0, 0, 0, 0, 80, 100])
export const DEFAULT_COVER_PCT = 88
export const SOLAR_WATTS = 740
export const AGENDA_WEEK = Object.freeze(['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'].map((weekday, index) => Object.freeze({
  date: '2026-12-' + String(21 + index).padStart(2, '0'),
  weekday,
  dayNumber: 21 + index
})))

const AGENDA_EVENTS = [
  [['09:00', 'Heat pump service']],
  [['17:30', 'School pickup'], ['19:00', 'Dinner at home']],
  [['10:30', 'Grocery delivery'], ['18:00', 'Swimming lesson']],
  [['16:30', 'Collect bakery order']],
  [['12:00', 'Family lunch']],
  [['09:30', 'Recycling centre']],
  []
]

function fixtureTasks() {
  return {
    'task.air-filters': {id: 'task.air-filters', text: 'Check the air filters', done: false, order: 0, revision: 1},
    'task.charge-bike': {id: 'task.charge-bike', text: 'Charge the bike', done: false, order: 1, revision: 1}
  }
}

function fixtureNotices() {
  return {
    'notice.garden-motion': {
      id: 'notice.garden-motion',
      text: '15:42 · Garden motion detected',
      order: 2,
      severity: 'info',
      read: false
    },
    'notice.solar-10kwh': {
      id: 'notice.solar-10kwh',
      text: '14:10 · Solar output passed 10 kWh',
      order: 1,
      severity: 'info',
      read: false
    }
  }
}

function fixtureSuggestions() {
  return {
    'suggestion.dining-kitchen-off': {
      id: 'suggestion.dining-kitchen-off',
      text: 'Daylight is strong in the kitchen and dining room. Switch off both lights?',
      actionLabel: 'Switch off',
      order: 0
    },
    'suggestion.living-blinds-open': {
      id: 'suggestion.living-blinds-open',
      text: 'Open the living room blinds to let in more daylight?',
      actionLabel: 'Open blinds',
      order: 1
    }
  }
}

function fixtureScenes() {
  return Object.fromEntries(SCENE_DEFS.map((scene, order) => [scene.id, {...scene, order}]))
}

function fixtureEvents() {
  const events = {}
  for (const [dayIndex, entries] of AGENDA_EVENTS.entries()) {
    for (const [entryIndex, [start, title]] of entries.entries()) {
      const id = 'event.' + AGENDA_WEEK[dayIndex].date + '.' + entryIndex
      events[id] = {id, date: AGENDA_WEEK[dayIndex].date, start, title, allDay: false, order: entryIndex}
    }
  }
  return events
}

export function fixtureForecast(instant) {
  return legacyForecastDays(new Date(instant)).map(day => ({
    date: day.date,
    label: day.label,
    condition: day.condition,
    highC: day.high,
    lowC: day.low,
    precipitationChancePct: day.rain,
    windKmh: day.wind
  }))
}

function fixtureEnergy(observedAt) {
  return legacyEnergy.map(([importWh, solarWh, exportWh], index) => {
    // December 2026 Paris is UTC+1. These UTC starts therefore display as
    // 00:00..16:00 local, matching the immutable reference histogram.
    const start = Date.UTC(2026, 11, 21, 23 + index, 0, 0)
    return {
      id: 'energy.' + String(index).padStart(2, '0'),
      startUtc: new Date(start).toISOString(),
      endUtc: new Date(start + 60 * 60 * 1000).toISOString(),
      revision: 1,
      importWh,
      solarWh,
      exportWh,
      complete: true,
      observedAt
    }
  })
}

function zoneFixture(legacy, zoneId, observedAt) {
  const readingValue = {temperatureC: legacy[1], humidityPct: legacy[2]}
  return {
    id: zoneId,
    legacyIndex: legacyIndexForZoneId(zoneId),
    displayName: legacy[0],
    levelId: ZONE_LEVEL_BY_ID[zoneId],
    anchor: [legacy[3], legacy[4], legacy[5]],
    reading: {value: readingValue, observedAt, quality: 'ok'}
  }
}

function entityValue(def, observedAt) {
  const zoneId = def.zoneId
  const legacyIndex = legacyIndexForZoneId(zoneId)
  const legacy = legacyZones[legacyIndex]
  if (def.kind === 'light') {
    const brightnessPct = INITIAL_BRIGHTNESS[legacyIndex]
    return {brightnessPct, on: brightnessPct > 0}
  }
  if (def.kind === 'cover') return {percentOpen: DEFAULT_COVER_PCT, moving: false}
  if (def.kind === 'climate') {
    return {
      mode: legacyIndex === 0 ? 'heat' : 'off',
      targetC: legacyIndex < 3 ? 21.5 : 19,
      measuredC: legacy[1],
      lockout: false
    }
  }
  if (def.kind === 'solar') return {watts: SOLAR_WATTS, generatedWh: 11910}
  return {temperatureC: legacy[1], humidityPct: legacy[2]}
}

export function createFixtureSnapshot({
  now = DEFAULT_FIXTURE_INSTANT,
  epoch = FIXTURE_EPOCH
} = {}) {
  const instant = new Date(now)
  if (!Number.isFinite(instant.getTime())) throw new RangeError('Invalid fixture instant')
  const observedAt = instant.toISOString()
  const zones = Object.fromEntries(ZONE_IDS_BY_LEGACY_INDEX.map((zoneId, index) =>
    [zoneId, zoneFixture(legacyZones[index], zoneId, observedAt)]))
  const entities = Object.fromEntries(ENTITY_DEFS.map(def => [def.id, {
    id: def.id,
    kind: def.kind,
    zoneId: def.zoneId,
    revision: 1,
    capabilities: {...def.capabilities},
    reported: {value: entityValue(def, observedAt), observedAt, quality: 'ok'}
  }]))
  return {
    v: 1,
    cursor: {epoch, seq: 0},
    serverTime: observedAt,
    timeZone: 'Europe/Paris',
    modelVersion: 'fixture-1',
    zones,
    entities,
    // Deliberately separate from entities; rebinding a device never changes a
    // zone ID or its geometry.
    bindingsByZone: Object.fromEntries(Object.entries(BINDINGS_BY_ZONE).map(([id, binding]) => [id, {...binding}])),
    energy: fixtureEnergy(observedAt),
    forecast: fixtureForecast(instant),
    events: fixtureEvents(),
    tasks: fixtureTasks(),
    notices: fixtureNotices(),
    suggestions: fixtureSuggestions(),
    scenes: fixtureScenes(),
    connected: true
  }
}

export function sortedByOrder(collection) {
  return Object.values(collection).sort((a, b) => (a.order ?? 0) - (b.order ?? 0) || a.id.localeCompare(b.id))
}

export function sortedNotices(collection) {
  return Object.values(collection).filter(notice => !notice.dismissed)
    .sort((a, b) => (b.order ?? 0) - (a.order ?? 0) || b.id.localeCompare(a.id))
}

export function eventsForDate(events, date) {
  return Object.values(events).filter(event => event.date === date)
    .sort((a, b) => (a.order ?? 0) - (b.order ?? 0) || a.id.localeCompare(b.id))
}

export function cloneSnapshot(snapshot) {
  return typeof structuredClone === 'function'
    ? structuredClone(snapshot)
    : JSON.parse(JSON.stringify(snapshot))
}

// Re-export for tests and view helpers that need the immutable legacy ordering.
export {legacyZones}
export {LEVEL_ID_BY_INDEX, isSolarZoneId}
