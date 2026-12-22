// Runtime contracts for the browser/gateway boundary. Keep these validators
// independent of Svelte so replay and transport tests can use the same schema.

import {isSolarZoneId, ZONE_IDS_BY_LEGACY_INDEX, ZONE_LEVEL_BY_ID} from './ids.js'

export const QUALITIES = Object.freeze(['ok', 'stale', 'missing', 'error'])
export const COMMAND_OPS = Object.freeze(['light.set', 'climate.set', 'cover.set', 'cover.stop'])
export const CLIMATE_MODES = Object.freeze(['off', 'heat', 'cool'])
export const ENTITY_KINDS = Object.freeze(['light', 'cover', 'climate', 'sensor', 'solar'])
export const RECEIPT_STATUSES = Object.freeze([
  'accepted', 'rejected', 'sent', 'confirmed', 'unverified', 'unknown'
])

// Every kind required to understand a snapshot/stream. An unknown required kind
// is a resynchronization condition rather than something to decode as data.
export const REQUIRED_DELTA_KINDS = Object.freeze([
  'gateway.health',
  'catalog.upsert',
  'catalog.delete',
  'entity.reported',
  'entity.deleted',
  'command.updated',
  'power.sample',
  'energy.bucket',
  'forecast.replace',
  'calendar.upsert',
  'calendar.delete',
  'task.upsert',
  'task.delete',
  'notice.add',
  'notice.ack',
  'suggestion.upsert',
  'suggestion.expire',
  'scene.progress'
])

export class ContractError extends Error {
  constructor(message, path = '') {
    super(path ? path + ': ' + message : message)
    this.name = 'ContractError'
    this.path = path
  }
}

const has = (object, key) => Object.hasOwn(object, key)
export function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function fail(message, path) {
  throw new ContractError(message, path)
}

function assertRecord(value, path) {
  if (!isRecord(value)) fail('expected object', path)
}

export function assertString(value, path, {max = 256, empty = false} = {}) {
  if (typeof value !== 'string') fail('expected string', path)
  if (!empty && value.trim().length === 0) fail('must not be empty', path)
  if (value.length > max) fail('exceeds ' + max + ' characters', path)
  return value
}

export function assertId(value, path) {
  assertString(value, path, {max:128})
  if (value !== value.trim() || has(Object.prototype, value) || /[\u0000-\u001f]/.test(value)) fail('invalid ID', path)
  return value
}

function assertBoolean(value, path) {
  if (typeof value !== 'boolean') fail('expected boolean', path)
}

function onlyKeys(record, keys, path) {
  for (const key of Object.keys(record)) if (!keys.includes(key)) fail('unknown field', path + '.' + key)
}

export function assertFinite(value, path, min = -Infinity, max = Infinity) {
  if (typeof value !== 'number' || !Number.isFinite(value)) fail('expected finite number', path)
  if (value < min || value > max) fail('outside [' + min + ', ' + max + ']', path)
  return value
}

export function assertSafeInt(value, path, min = 0, max = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value)) fail('expected safe integer', path)
  if (value < min || value > max) fail('outside [' + min + ', ' + max + ']', path)
  return value
}

export function assertInstant(value, path) {
  assertString(value, path, {max: 64})
  if (!/^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,9})?Z$/.test(value) || !Number.isFinite(Date.parse(value)))
    fail('expected RFC 3339 UTC instant', path)
  assertDate(value.slice(0,10), path)
  return value
}

export function assertDate(value, path) {
  assertString(value, path, {max: 10})
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value) || !Number.isFinite(Date.parse(value)) ||
      new Date(value).toISOString().slice(0,10) !== value) fail('expected ISO civil date', path)
  return value
}

export function assertEnum(value, allowed, path) {
  if (!allowed.includes(value)) fail('expected one of ' + allowed.join(', '), path)
  return value
}

export function validateCursor(value, path = 'cursor') {
  assertRecord(value, path)
  return {
    epoch: assertString(value.epoch, path + '.epoch', {max: 128}),
    seq: assertSafeInt(value.seq, path + '.seq')
  }
}

export function validateReading(value, path, validateValue = () => {}) {
  assertRecord(value, path)
  assertInstant(value.observedAt, path + '.observedAt')
  assertEnum(value.quality, QUALITIES, path + '.quality')
  if (value.value === undefined || (value.quality === 'ok' && value.value === null)) fail('missing reading', path)
  if (value.value !== null) validateValue(value.value, path + '.value')
  return value
}

export function validateCommand(value, path = 'command') {
  assertRecord(value, path)
  onlyKeys(value, ['id','entityId','expectedRevision','op','expiresAt','args'], path)
  assertId(value.id, path + '.id')
  assertId(value.entityId, path + '.entityId')
  assertSafeInt(value.expectedRevision, path + '.expectedRevision')
  assertEnum(value.op, COMMAND_OPS, path + '.op')
  assertInstant(value.expiresAt, path + '.expiresAt')
  assertRecord(value.args, path + '.args')
  if (value.op === 'light.set') {
    onlyKeys(value.args, ['brightnessPct'], path + '.args')
    assertFinite(value.args.brightnessPct, path + '.args.brightnessPct', 0, 100)
  } else if (value.op === 'cover.set') {
    onlyKeys(value.args, ['percentOpen'], path + '.args')
    assertFinite(value.args.percentOpen, path + '.args.percentOpen', 0, 100)
  } else if (value.op === 'cover.stop') {
    if (Object.keys(value.args).length) fail('cover.stop takes no arguments', path + '.args')
  } else if (value.op === 'climate.set') {
    onlyKeys(value.args, ['mode','targetC'], path + '.args')
    if (!has(value.args, 'mode') && !has(value.args, 'targetC'))
      fail('climate.set needs mode and/or targetC', path + '.args')
    if (has(value.args, 'mode')) assertEnum(value.args.mode, CLIMATE_MODES, path + '.args.mode')
    if (has(value.args, 'targetC')) assertFinite(value.args.targetC, path + '.args.targetC', -40, 80)
  }
  return value
}

export function validateReceipt(value, path = 'receipt', depth = 0) {
  if (depth > 4) fail('receipt children too deeply nested', path)
  assertRecord(value, path)
  assertId(value.id, path + '.id')
  assertEnum(value.status, RECEIPT_STATUSES, path + '.status')
  assertInstant(value.updatedAt, path + '.updatedAt')
  if (value.reason !== undefined) assertString(value.reason, path + '.reason', {max: 512, empty: true})
  if (value.resultRevision !== undefined) assertSafeInt(value.resultRevision, path + '.resultRevision')
  if (value.children !== undefined) {
    if (!Array.isArray(value.children) || value.children.length > 256) fail('invalid children', path + '.children')
    for (const [index, child] of value.children.entries()) validateReceipt(child, path + '.children[' + index + ']', depth + 1)
  }
  return value
}

export function validateDelta(value, path = 'delta') {
  assertRecord(value, path)
  if (value.v !== 1) fail('unsupported version', path + '.v')
  validateCursor(value, path)
  assertString(value.kind, path + '.kind', {max: 128})
  assertId(value.id, path + '.id')
  assertSafeInt(value.revision, path + '.revision')
  assertInstant(value.at, path + '.at')
  if (value.commandId !== undefined) assertId(value.commandId, path + '.commandId')
  if (!has(value, 'payload')) fail('missing payload', path)
  return value
}

function validateAnchor(value, path) {
  if (!Array.isArray(value) || value.length !== 3) fail('expected three coordinates', path)
  for (const [index, coordinate] of value.entries()) assertFinite(coordinate, path + '[' + index + ']', -1000, 1000)
}

function validateZone(value, path) {
  assertRecord(value, path)
  assertId(value.id, path + '.id')
  assertSafeInt(value.legacyIndex, path + '.legacyIndex', 0, 13)
  assertString(value.displayName, path + '.displayName', {max: 128})
  assertString(value.levelId, path + '.levelId', {max: 64})
  if (ZONE_IDS_BY_LEGACY_INDEX[value.legacyIndex] !== value.id || ZONE_LEVEL_BY_ID[value.id] !== value.levelId)
    fail('zone ID does not match model location', path)
  validateAnchor(value.anchor, path + '.anchor')
  validateReading(value.reading, path + '.reading', (reading, readingPath) => {
    assertRecord(reading, readingPath)
    if (reading.temperatureC !== null && reading.temperatureC !== undefined)
      assertFinite(reading.temperatureC, readingPath + '.temperatureC', -80, 100)
    if (reading.humidityPct !== null && reading.humidityPct !== undefined)
      assertFinite(reading.humidityPct, readingPath + '.humidityPct', 0, 100)
  })
}

function bounds(range, path, min, max) {
  assertRecord(range, path)
  assertFinite(range.min, path + '.min', min, max)
  assertFinite(range.max, path + '.max', range.min, max)
}

function validateCapabilities({kind, capabilities: caps}, path) {
  assertRecord(caps, path)
  if (kind === 'light') {
    assertBoolean(caps.onOff, path + '.onOff')
    bounds(caps.brightnessPct, path + '.brightnessPct', 0, 100)
  } else if (kind === 'cover') {
    assertBoolean(caps.stop, path + '.stop')
    bounds(caps.percentOpen, path + '.percentOpen', 0, 100)
  } else if (kind === 'climate') {
    if (!Array.isArray(caps.modes) || !caps.modes.includes('off') || caps.modes.length > CLIMATE_MODES.length ||
        new Set(caps.modes).size !== caps.modes.length) fail('invalid climate modes', path)
    for (const mode of caps.modes) assertEnum(mode, CLIMATE_MODES, path + '.modes')
    assertBoolean(caps.lockout, path + '.lockout')
    bounds(caps.targetC, path + '.targetC', -40, 80)
    assertFinite(caps.targetC.stepC, path + '.targetC.stepC', 0.01, 120)
  } else if (caps.readOnly !== true) fail('read-only capability required', path)
}

export function validateReport(entity, reading, path = 'reported') {
  const {kind, capabilities: caps} = entity
  validateReading(reading, path, (value, key) => {
    assertRecord(value, key)
    if (kind === 'light') {
      onlyKeys(value, ['brightnessPct','on'], key)
      assertFinite(value.brightnessPct, key + '.brightnessPct', 0, 100)
      if (value.on !== undefined && value.on !== (value.brightnessPct > 0)) fail('inconsistent light state', key)
    } else if (kind === 'cover') {
      onlyKeys(value, ['percentOpen','moving'], key)
      assertFinite(value.percentOpen, key + '.percentOpen', 0, 100)
      if (value.moving !== undefined) assertBoolean(value.moving, key + '.moving')
    } else if (kind === 'climate') {
      onlyKeys(value, ['mode','targetC','measuredC','lockout'], key)
      assertEnum(value.mode, caps.modes, key + '.mode')
      assertFinite(value.targetC, key + '.targetC', caps.targetC.min, caps.targetC.max)
      if (value.lockout !== undefined) assertBoolean(value.lockout, key + '.lockout')
      if (value.measuredC != null) assertFinite(value.measuredC, key + '.measuredC', -80, 100)
    } else if (kind === 'sensor') {
      onlyKeys(value, ['temperatureC','humidityPct'], key)
      if (!has(value,'temperatureC') && !has(value,'humidityPct')) fail('missing sensor values', key)
      if (value.temperatureC != null) assertFinite(value.temperatureC, key + '.temperatureC', -80, 100)
      if (value.humidityPct != null) assertFinite(value.humidityPct, key + '.humidityPct', 0, 100)
    } else {
      onlyKeys(value, ['watts','generatedWh'], key)
      assertFinite(value.watts, key + '.watts', 0, 1e9)
      if (value.generatedWh !== undefined) assertFinite(value.generatedWh, key + '.generatedWh', 0, 1e12)
    }
  })
  return reading
}

export function validateEntity(value, path = 'entity') {
  assertRecord(value, path)
  assertId(value.id, path + '.id')
  assertEnum(value.kind, ENTITY_KINDS, path + '.kind')
  assertId(value.zoneId, path + '.zoneId')
  assertSafeInt(value.revision, path + '.revision')
  validateCapabilities(value, path + '.capabilities')
  validateReport(value, value.reported, path + '.reported')
  return value
}

export function validateBinding(binding, zoneId, entities, path = 'binding') {
  assertRecord(binding, path)
  onlyKeys(binding, ['zoneId','lightId','coverId','climateId','sensorId','solarId'], path)
  if (binding.zoneId !== undefined && binding.zoneId !== zoneId) fail('binding zone ID mismatch', path)
  for (const kind of ENTITY_KINDS) {
    const key = kind + 'Id'
    if (!has(binding, key)) continue
    const id = assertId(binding[key], path + '.' + key)
    const entity = entities[id]
    if (!entity || entity.kind !== kind || entity.zoneId !== zoneId || isSolarZoneId(zoneId) !== (kind === 'solar'))
      fail('binding references unknown or incompatible entity', path + '.' + key)
  }
}

export function validatePowerSample(sample, path = 'power.sample') {
  assertRecord(sample, path)
  assertInstant(sample.observedAt, path + '.observedAt')
  for (const field of ['importW','exportW','solarW','loadW']) assertFinite(sample[field], path + '.' + field, 0, 1e9)
  return sample
}

export function validateEnergyBucket(value, path = 'energyBucket') {
  assertRecord(value, path)
  assertId(value.id, path + '.id')
  assertInstant(value.startUtc, path + '.startUtc')
  assertInstant(value.endUtc, path + '.endUtc')
  if (Date.parse(value.endUtc) <= Date.parse(value.startUtc)) fail('endUtc must follow startUtc', path)
  assertSafeInt(value.revision, path + '.revision')
  for (const field of ['importWh', 'solarWh', 'exportWh']) assertFinite(value[field], path + '.' + field, 0, 1e9)
  if (typeof value.complete !== 'boolean') fail('expected boolean', path + '.complete')
  return value
}

export function validateForecastDay(value, path = 'forecastDay') {
  assertRecord(value, path)
  assertDate(value.date, path + '.date')
  assertString(value.condition, path + '.condition', {max: 128})
  if (value.highC !== null) assertFinite(value.highC, path + '.highC', -100, 100)
  if (value.lowC !== null) assertFinite(value.lowC, path + '.lowC', -100, 100)
  if (value.lowC !== null && value.highC !== null && value.lowC > value.highC) fail('lowC must not exceed highC', path)
  if (value.precipitationChancePct !== null) assertFinite(value.precipitationChancePct, path + '.precipitationChancePct', 0, 100)
  if (value.windKmh !== null) assertFinite(value.windKmh, path + '.windKmh', 0, 1000)
  if (value.label !== undefined) assertString(value.label, path + '.label', {max: 32})
  return value
}

export function validateForecast(value, path = 'forecast') {
  if (!Array.isArray(value) || value.length > 32) fail('invalid forecast collection', path)
  let previous = ''
  const dates = new Set()
  for (const [index, day] of value.entries()) {
    validateForecastDay(day, path + '[' + index + ']')
    if (dates.has(day.date)) fail('duplicate forecast date', path + '[' + index + '].date')
    if (previous && day.date <= previous) fail('forecast must be date ordered', path + '[' + index + '].date')
    dates.add(day.date)
    previous = day.date
  }
  return value
}

export function validateActivityItem(field, id, item) {
  const path = field + '.' + id
  assertId(id, path)
  assertRecord(item, path)
  if (item.id !== id) fail('ID must match collection key', path)
  if (item.revision !== undefined) assertSafeInt(item.revision, path + '.revision')
  if (item.order !== undefined) assertSafeInt(item.order, path + '.order')
  if (field === 'tasks') {
    assertString(item.text, path + '.text', {max:70})
    assertBoolean(item.done, path + '.done')
    if (item.dueDate != null) assertDate(item.dueDate, path + '.dueDate')
  } else if (field === 'events') {
    assertString(item.title, path + '.title')
    assertDate(item.date, path + '.date')
    if (item.allDay !== undefined) assertBoolean(item.allDay, path + '.allDay')
    if (!item.allDay && !/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(item.start)) fail('invalid start time', path)
  } else if (field === 'notices') {
    assertString(item.text, path + '.text', {max:512})
    assertEnum(item.severity, ['info','warning','error','critical'], path + '.severity')
    assertBoolean(item.read, path + '.read')
    if (item.dismissed !== undefined) assertBoolean(item.dismissed, path + '.dismissed')
  } else if (field === 'suggestions') {
    assertString(item.text, path + '.text', {max:512})
    assertString(item.actionLabel, path + '.actionLabel', {max:128})
    if (item.expired !== undefined) assertBoolean(item.expired, path + '.expired')
  } else if (field === 'scenes') {
    assertString(item.label, path + '.label', {max:128})
    assertString(item.message, path + '.message')
  }
  return item
}

function validateActivityCollections(snapshot) {
  for (const field of ['events', 'tasks', 'notices', 'suggestions', 'scenes']) {
    const collection = snapshot[field]
    assertRecord(collection, field)
    const entries = Object.entries(collection)
    if (entries.length > 2000) fail('collection exceeds 2000 entries', field)
    for (const [id, item] of entries) validateActivityItem(field, id, item)
  }
}

export function validateSnapshot(value, path = 'snapshot') {
  assertRecord(value, path)
  if (value.v !== 1) fail('unsupported version', path + '.v')
  validateCursor(value.cursor, path + '.cursor')
  assertInstant(value.serverTime, path + '.serverTime')
  assertString(value.timeZone, path + '.timeZone', {max: 128})
  assertString(value.modelVersion, path + '.modelVersion', {max: 128})
  assertRecord(value.zones, path + '.zones')
  if (Object.keys(value.zones).length > 128) fail('too many zones', path + '.zones')
  for (const [id, zone] of Object.entries(value.zones)) {
    validateZone(zone, path + '.zones.' + id)
    if (zone.id !== id) fail('zone ID must match key', path + '.zones.' + id)
  }
  assertRecord(value.entities, path + '.entities')
  if (Object.keys(value.entities).length > 2000) fail('too many entities', path + '.entities')
  for (const [id, entity] of Object.entries(value.entities)) {
    validateEntity(entity, path + '.entities.' + id)
    if (entity.id !== id) fail('entity ID must match key', path + '.entities.' + id)
    if (!has(value.zones, entity.zoneId)) fail('entity references unknown zone', path + '.entities.' + id)
  }
  assertRecord(value.bindingsByZone, path + '.bindingsByZone')
  for (const [zoneId, binding] of Object.entries(value.bindingsByZone)) {
    if (!has(value.zones, zoneId)) fail('binding references unknown zone', path + '.bindingsByZone.' + zoneId)
    validateBinding(binding, zoneId, value.entities, path + '.bindingsByZone.' + zoneId)
  }
  if (value.powerSamples !== undefined) {
    assertRecord(value.powerSamples, path + '.powerSamples')
    if (Object.keys(value.powerSamples).length > 128) fail('too many power meters', path)
    for (const [id, sample] of Object.entries(value.powerSamples)) {
      assertId(id, path + '.powerSamples')
      validatePowerSample(sample, path + '.powerSamples.' + id)
      assertSafeInt(sample.revision, path + '.powerSamples.' + id + '.revision')
    }
  }
  if (!Array.isArray(value.energy) || value.energy.length > 2000) fail('invalid energy collection', path + '.energy')
  let previousStart = ''
  const starts = new Set()
  for (const [index, bucket] of value.energy.entries()) {
    validateEnergyBucket(bucket, path + '.energy[' + index + ']')
    if (starts.has(bucket.startUtc)) fail('duplicate bucket start', path + '.energy[' + index + ']')
    if (previousStart && Date.parse(bucket.startUtc) <= Date.parse(previousStart)) fail('energy must be time ordered', path + '.energy[' + index + ']')
    starts.add(bucket.startUtc)
    previousStart = bucket.startUtc
  }
  validateForecast(value.forecast, path + '.forecast')
  validateActivityCollections(value)
  if (typeof value.connected !== 'boolean') fail('expected boolean', path + '.connected')
  if (value.writable !== undefined && typeof value.writable !== 'boolean') fail('expected boolean', path + '.writable')
  return value
}

export function decodeSnapshot(unknown) {
  return validateSnapshot(unknown)
}

export function decodeDelta(unknown) {
  return validateDelta(unknown)
}

export function decodeReceipt(unknown) {
  return validateReceipt(unknown)
}
