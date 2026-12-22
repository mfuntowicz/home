// Stable domain identifiers. Legacy numeric zone indices are mapped once here
// and never used as component identifiers.
const LEGACY_LAYER_INDICES = [
  [11, 12, 13],
  [0, 1, 2, 3, 4, 5],
  [6, 7, 8],
  [9, 10]
]

export const LEVEL_DEFS = Object.freeze([
  Object.freeze({id: 'outside', label: 'Outside', legacyIndex: 0}),
  Object.freeze({id: 'ground', label: 'Ground', legacyIndex: 1}),
  Object.freeze({id: 'upstairs', label: 'Upstairs', legacyIndex: 2}),
  Object.freeze({id: 'basement', label: 'Basement', legacyIndex: 3})
])
export const LEVEL_IDS = Object.freeze(LEVEL_DEFS.map(level => level.id))
export const LEVEL_BY_ID = Object.freeze(Object.fromEntries(LEVEL_DEFS.map(level => [level.id, level])))
export const LEVEL_INDEX_BY_ID = Object.freeze(Object.fromEntries(LEVEL_DEFS.map(level => [level.id, level.legacyIndex])))
export const LEVEL_ID_BY_INDEX = Object.freeze(Object.fromEntries(LEVEL_DEFS.map(level => [level.legacyIndex, level.id])))

// One-time legacy index -> stable zone ID table (see plan section 6.1).
export const ZONE_IDS_BY_LEGACY_INDEX = Object.freeze([
  'ground.living',
  'ground.dining',
  'ground.kitchen',
  'ground.ch1',
  'ground.ch2',
  'ground.entrance',
  'upstairs.ch3',
  'upstairs.ch4',
  'upstairs.bathroom',
  'basement.cave1',
  'basement.cave2',
  'outside.solar',
  'outside.garden',
  'outside.porch'
])

export const LEGACY_INDEX_BY_ZONE_ID = Object.freeze(
  Object.fromEntries(ZONE_IDS_BY_LEGACY_INDEX.map((id, index) => [id, index]))
)

export const ZONE_SHORT_KEY = Object.freeze(Object.fromEntries(
  ZONE_IDS_BY_LEGACY_INDEX.map(id => [id, id.split('.').slice(1).join('-')])
))

export const LEGACY_LEVEL_INDEX_BY_ZONE_ID = Object.freeze(
  Object.fromEntries(LEGACY_LAYER_INDICES.flatMap((indices, levelIndex) =>
    indices.map(index => [ZONE_IDS_BY_LEGACY_INDEX[index], levelIndex])))
)

export const ZONE_LEVEL_BY_ID = Object.freeze(
  Object.fromEntries(Object.entries(LEGACY_LEVEL_INDEX_BY_ZONE_ID)
    .map(([zoneId, levelIndex]) => [zoneId, LEVEL_ID_BY_INDEX[levelIndex]]))
)

export const ZONES_BY_LEVEL = Object.freeze(Object.fromEntries(
  LEVEL_DEFS.map(level => [
    level.id,
    Object.freeze(LEGACY_LAYER_INDICES[level.legacyIndex].map(index => ZONE_IDS_BY_LEGACY_INDEX[index]))
  ])
))

export const ZONE_IDS = Object.freeze([...ZONE_IDS_BY_LEGACY_INDEX])

const SOLAR_ZONE_ID = 'outside.solar'
const INTERIOR_ZONE_IDS = Object.freeze(ZONE_IDS_BY_LEGACY_INDEX.slice(0, 9))

export function isLegacyZoneIndex(index) {
  return Number.isInteger(index) && index >= 0 && index < ZONE_IDS_BY_LEGACY_INDEX.length
}

export function zoneIdForLegacyIndex(index) {
  if (!isLegacyZoneIndex(index)) throw new RangeError('Unknown legacy zone index: ' + index)
  return ZONE_IDS_BY_LEGACY_INDEX[index]
}

export function legacyIndexForZoneId(zoneId) {
  if (!Object.hasOwn(LEGACY_INDEX_BY_ZONE_ID, zoneId)) throw new RangeError('Unknown zone ID: ' + zoneId)
  return LEGACY_INDEX_BY_ZONE_ID[zoneId]
}

export function zoneIdsForLegacyLayer(layerIndex) {
  if (!Number.isInteger(layerIndex) || layerIndex < 0 || layerIndex >= LEGACY_LAYER_INDICES.length)
    throw new RangeError('Unknown legacy layer index: ' + layerIndex)
  return ZONES_BY_LEVEL[LEVEL_ID_BY_INDEX[layerIndex]]
}

export function levelIdForZoneId(zoneId) {
  if (!Object.hasOwn(ZONE_LEVEL_BY_ID, zoneId)) throw new RangeError('Unknown zone ID: ' + zoneId)
  return ZONE_LEVEL_BY_ID[zoneId]
}

export function firstZoneForLevel(levelId) {
  if (!Object.hasOwn(ZONES_BY_LEVEL, levelId)) throw new RangeError('Unknown level ID: ' + levelId)
  return ZONES_BY_LEVEL[levelId][0]
}

export function isSolarZoneId(zoneId) {
  return zoneId === SOLAR_ZONE_ID
}

export function isConditionedZoneId(zoneId) {
  return INTERIOR_ZONE_IDS.includes(zoneId)
}

export function zoneKey(zoneId) {
  if (!Object.hasOwn(ZONE_SHORT_KEY, zoneId)) throw new RangeError('Unknown zone ID: ' + zoneId)
  return ZONE_SHORT_KEY[zoneId]
}

export function lightEntityId(zoneId) {
  return isSolarZoneId(zoneId) ? null : 'light.' + zoneKey(zoneId)
}
export function coverEntityId(zoneId) {
  return isConditionedZoneId(zoneId) ? 'cover.' + zoneKey(zoneId) : null
}
export function climateEntityId(zoneId) {
  return isConditionedZoneId(zoneId) ? 'climate.' + zoneKey(zoneId) : null
}
export function sensorEntityId(zoneId) {
  return isSolarZoneId(zoneId) ? null : 'sensor.' + zoneKey(zoneId) + '.th'
}
export const SOLAR_ENTITY_ID = 'solar.array'

const bindingEntries = ZONE_IDS_BY_LEGACY_INDEX.map(zoneId => {
  const binding = {zoneId}
  const lightId = lightEntityId(zoneId)
  const coverId = coverEntityId(zoneId)
  const climateId = climateEntityId(zoneId)
  const sensorId = sensorEntityId(zoneId)
  if (lightId) binding.lightId = lightId
  if (coverId) binding.coverId = coverId
  if (climateId) binding.climateId = climateId
  if (sensorId) binding.sensorId = sensorId
  if (isSolarZoneId(zoneId)) binding.solarId = SOLAR_ENTITY_ID
  return [zoneId, Object.freeze(binding)]
})

// Bindings are a separate lookup from entity records. Components resolve an
// action through this map rather than assuming that a zone ID is an entity ID.
export const BINDINGS_BY_ZONE = Object.freeze(Object.fromEntries(bindingEntries))

const entityDefs = []
const entityCapabilities = Object.freeze({
  light: Object.freeze({
    onOff: true,
    brightnessPct: Object.freeze({min: 0, max: 100, unit: '%'})
  }),
  cover: Object.freeze({
    percentOpen: Object.freeze({min: 0, max: 100, unit: '%'}),
    stop: false
  }),
  climate: Object.freeze({
    modes: Object.freeze(['off', 'heat', 'cool']),
    targetC: Object.freeze({min: 14, max: 26, stepC: 0.5}),
    lockout: false
  }),
  sensor: Object.freeze({readOnly: true}),
  solar: Object.freeze({readOnly: true})
})

for (const [zoneId, binding] of Object.entries(BINDINGS_BY_ZONE)) {
  if (binding.lightId) entityDefs.push(Object.freeze({
    id: binding.lightId, kind: 'light', zoneId, capabilities: entityCapabilities.light
  }))
  if (binding.coverId) entityDefs.push(Object.freeze({
    id: binding.coverId, kind: 'cover', zoneId, capabilities: entityCapabilities.cover
  }))
  if (binding.climateId) entityDefs.push(Object.freeze({
    id: binding.climateId, kind: 'climate', zoneId, capabilities: entityCapabilities.climate
  }))
  if (binding.sensorId) entityDefs.push(Object.freeze({
    id: binding.sensorId, kind: 'sensor', zoneId, capabilities: entityCapabilities.sensor
  }))
  if (binding.solarId) entityDefs.push(Object.freeze({
    id: binding.solarId, kind: 'solar', zoneId, capabilities: entityCapabilities.solar
  }))
}

export const ENTITY_DEFS = Object.freeze(entityDefs)
export const ENTITY_DEF_BY_ID = Object.freeze(Object.fromEntries(ENTITY_DEFS.map(def => [def.id, def])))
export const ENTITY_IDS = Object.freeze(ENTITY_DEFS.map(def => def.id))
export const CAPABILITIES_BY_KIND = entityCapabilities

// Roving tool order matches the reference toolbar. Codes are UI values, not
// zone indices; pin CSS uses the stable numeric codes below.
export const TOOL_DEFS = Object.freeze([
  Object.freeze({id: 'inspect', code: 0, label: 'Inspect'}),
  Object.freeze({id: 'lights', code: 1, label: 'Lights'}),
  Object.freeze({id: 'heat', code: 2, label: 'Heat'}),
  Object.freeze({id: 'cool', code: 3, label: 'Cool'}),
  Object.freeze({id: 'humidity', code: 4, label: 'Humidity'})
])
export const TOOL_BY_ID = Object.freeze(Object.fromEntries(TOOL_DEFS.map(tool => [tool.id, tool])))
export const TOOL_IDS = Object.freeze(TOOL_DEFS.map(tool => tool.id))

export const SCENE_DEFS = Object.freeze([
  Object.freeze({id: 'welcome', label: 'Welcome', message: 'Lighting restored, lounge heating on'}),
  Object.freeze({id: 'movie', label: 'Movie', message: 'Living room dimmed'}),
  Object.freeze({id: 'night', label: 'Night', message: 'Hall and porch at 20%'}),
  Object.freeze({id: 'all-off', label: 'All off', message: 'Lights and climate off'})
])
export const SCENE_IDS = Object.freeze(SCENE_DEFS.map(scene => scene.id))
