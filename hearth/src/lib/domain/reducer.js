import {
  ContractError,
  REQUIRED_DELTA_KINDS,
  assertInstant,
  assertId,
  assertString,
  decodeDelta,
  decodeSnapshot,
  isRecord,
  validateActivityItem,
  validateBinding,
  validateEntity,
  validateEnergyBucket,
  validateForecast,
  validateReceipt,
  validateReport,
  validatePowerSample
} from './contracts.js'

export function createEmptyState() {
  return {
    v: 1,
    status: 'idle',
    connected: false,
    writeAllowed: false,
    writable: false,
    needsResync: false,
    error: null,
    generation: 0,
    cursor: null,
    serverTime: null,
    timeZone: 'Europe/Paris',
    modelVersion: null,
    zones: {},
    entities: {},
    bindingsByZone: {},
    powerSamples: {},
    forecastRevision: -1,
    energy: [],
    forecast: [],
    events: {},
    tasks: {},
    notices: {},
    suggestions: {},
    scenes: {},
    sceneRuns: {},
    health: null,
    tombstones: {},
    taskTombstones: {},
    eventTombstones: {},
    suggestionTombstones: {},
    pendingCommands: {},
    receipts: {}
  }
}

export function applySnapshot(state, unknownSnapshot) {
  const snapshot = decodeSnapshot(unknownSnapshot)
  const sameEpoch = state.cursor?.epoch === snapshot.cursor.epoch
  return {
    ...state,
    status: snapshot.connected ? 'ready' : 'offline',
    connected: snapshot.connected,
    // Health can restore connectivity, not grant authority beyond the snapshot.
    writeAllowed: snapshot.writable !== false,
    writable: snapshot.connected && snapshot.writable !== false,
    needsResync: false,
    error: null,
    generation: state.generation + 1,
    cursor: {...snapshot.cursor},
    serverTime: snapshot.serverTime,
    timeZone: snapshot.timeZone,
    modelVersion: snapshot.modelVersion,
    zones: snapshot.zones,
    entities: snapshot.entities,
    bindingsByZone: snapshot.bindingsByZone,
    powerSamples: snapshot.powerSamples ?? {},
    forecastRevision: -1,
    sceneRuns: {},
    health: null,
    energy: snapshot.energy,
    forecast: snapshot.forecast,
    events: snapshot.events,
    tasks: snapshot.tasks,
    notices: snapshot.notices,
    suggestions: snapshot.suggestions,
    scenes: snapshot.scenes,
    // Pending IDs survive a resnapshot until status() reconciles them.
    pendingCommands: state.pendingCommands,
    receipts: state.receipts,
    tombstones: sameEpoch ? state.tombstones : {},
    taskTombstones: sameEpoch ? state.taskTombstones : {},
    eventTombstones: sameEpoch ? state.eventTombstones : {},
    suggestionTombstones: sameEpoch ? state.suggestionTombstones : {}
  }
}

function resync(state, reason) {
  return {
    state: {...state, status: 'resync', needsResync: true, writable: false, error: reason},
    accepted: false,
    reason,
    resync: true
  }
}

function advanced(state, delta, patch = {}, reason = 'applied') {
  return {
    state: {...state, ...patch, cursor: {epoch: delta.epoch, seq: delta.seq}, error: null},
    accepted: true,
    reason,
    resync: false
  }
}

function stale(state, delta, reason = 'stale_revision') {
  // Cursor continuity is independent from whether an entity revision changed
  // visible state.
  return advanced(state, delta, {}, reason)
}

function requireCapacity(collection, id, max = 2000) {
  if (!Object.hasOwn(collection,id) && Object.keys(collection).length >= max)
    throw new ContractError('collection limit exceeded')
}

function withoutEntityBinding(bindings, entity) {
  if (!entity) return bindings
  const key = entity.kind + 'Id'
  const binding = bindings[entity.zoneId]
  if (binding?.[key] !== entity.id) return bindings
  const next = {...binding}
  delete next[key]
  return {...bindings, [entity.zoneId]:next}
}

function applyEntityReported(state, delta) {
  const payload = delta.payload
  if (!isRecord(payload)) throw new ContractError('expected entity payload', delta.id)
  const {observedAt, quality, ...fields} = payload
  const tombstone = state.tombstones[delta.id] ?? -1
  // A deleted ID remains inspectable in the stream, but an older report is
  // consumed without recreating the entity. A genuinely new device returns via
  // catalog.upsert with fresh capabilities and bindings.
  if (delta.revision <= tombstone) return stale(state, delta, 'tombstoned')
  const current = state.entities[delta.id]
  if (!current) throw new ContractError('report for unknown entity', delta.id)
  const value = Object.keys(fields).length === 0 ? null : fields
  const reported = validateReport(current, {value, observedAt, quality}, 'entity.reported.payload')
  if (delta.revision <= current.revision) return stale(state, delta, 'stale_revision')
  const entities = {
    ...state.entities,
    [delta.id]: {
      ...current,
      revision: delta.revision,
      reported
    }
  }
  return advanced(state, delta, {entities})
}

function applyEntityDeleted(state, delta) {
  const currentRevision = state.entities[delta.id]?.revision ?? -1
  const previousTombstone = state.tombstones[delta.id] ?? -1
  if (delta.revision <= currentRevision || delta.revision <= previousTombstone)
    return stale(state, delta, 'stale_delete')
  requireCapacity(state.tombstones, delta.id)
  const entities = {...state.entities}
  delete entities[delta.id]
  return advanced(state, delta, {
    entities,
    bindingsByZone: withoutEntityBinding(state.bindingsByZone, state.entities[delta.id]),
    tombstones: {...state.tombstones, [delta.id]: Math.max(delta.revision, previousTombstone)}
  })
}

function applyCatalogUpsert(state, delta) {
  const payload = delta.payload
  if (!isRecord(payload) || !isRecord(payload.entity)) throw new ContractError('catalog.upsert needs entity')
  const entity = validateEntity(payload.entity)
  if (entity.id !== delta.id || entity.revision !== delta.revision) throw new ContractError('catalog entity identity mismatch')
  if (!state.zones[entity.zoneId]) throw new ContractError('catalog entity references unknown zone')
  const current = state.entities[delta.id]
  const tombstone = state.tombstones[delta.id] ?? -1
  if (delta.revision <= tombstone || (current && delta.revision <= current.revision)) return stale(state, delta)
  if (current && (entity.kind !== current.kind || entity.zoneId !== current.zoneId))
    throw new ContractError('device identity changed without deletion')
  requireCapacity(state.entities, delta.id)
  const entities = {...state.entities, [delta.id]:entity}
  let bindingsByZone = state.bindingsByZone
  if (payload.binding !== undefined) {
    const key = entity.kind + 'Id'
    validateBinding(payload.binding, entity.zoneId, entities)
    if (payload.binding[key] !== entity.id) throw new ContractError('binding must target the updated device')
    const currentBinding = bindingsByZone[entity.zoneId]
    for (const [field,id] of Object.entries(payload.binding)) {
      if (field !== key && field !== 'zoneId' && currentBinding?.[field] !== id)
        throw new ContractError('cannot rebind an unrelated device')
    }
    bindingsByZone = {...bindingsByZone, [entity.zoneId]:{...currentBinding, zoneId:entity.zoneId, [key]:entity.id}}
  }
  return advanced(state, delta, {entities,bindingsByZone})
}

function applyPowerSample(state, delta) {
  const sample = validatePowerSample(delta.payload)
  if (delta.revision <= (state.powerSamples[delta.id]?.revision ?? -1)) return stale(state,delta)
  requireCapacity(state.powerSamples, delta.id, 128)
  return advanced(state, delta, {powerSamples:{...state.powerSamples, [delta.id]:{...sample, revision:delta.revision}}})
}

function applyEnergyBucket(state, delta) {
  const bucket = validateEnergyBucket(delta.payload, 'energy.bucket.payload')
  if (bucket.revision !== delta.revision || bucket.id !== delta.id) throw new ContractError('bucket identity mismatch')
  const start = Date.parse(bucket.startUtc)
  const index = state.energy.findIndex(item => Date.parse(item.startUtc) >= start)
  const existing = index >= 0 && Date.parse(state.energy[index].startUtc) === start ? state.energy[index] : null
  if (existing && bucket.revision <= existing.revision) return stale(state, delta, 'stale_bucket')
  if (!existing && state.energy.length >= 2000) throw new ContractError('energy collection limit exceeded')
  const energy = [...state.energy]
  if (existing) energy[index] = {...bucket, startUtc:existing.startUtc}
  else energy.splice(index < 0 ? energy.length : index, 0, bucket)
  return advanced(state, delta, {energy})
}

function applyForecastReplace(state, delta) {
  const days = Array.isArray(delta.payload) ? delta.payload : delta.payload?.days
  const forecast = validateForecast(days, 'forecast.replace.payload')
  if (delta.revision <= state.forecastRevision) return stale(state, delta)
  return advanced(state, delta, {forecast, forecastRevision:delta.revision})
}

function activityRevision(state, collection, id, tombstones) {
  return Math.max(state[collection][id]?.revision ?? -1, state[tombstones][id] ?? -1)
}

function applyCalendarUpsert(state, delta) {
  const event = validateActivityItem('events', delta.id, delta.payload)
  requireCapacity(state.events,delta.id)
  if (delta.revision <= activityRevision(state, 'events', delta.id, 'eventTombstones')) return stale(state, delta)
  return advanced(state, delta, {events: {...state.events, [delta.id]: {...event, revision: delta.revision}}})
}

function applyCalendarDelete(state, delta) {
  if (delta.revision <= activityRevision(state, 'events', delta.id, 'eventTombstones')) return stale(state, delta)
  const events = {...state.events}
  delete events[delta.id]
  return advanced(state, delta, {
    events,
    eventTombstones: {...state.eventTombstones, [delta.id]: delta.revision}
  })
}

function normalizeTask(id, payload, previous, revision) {
  if (!isRecord(payload)) throw new ContractError('task.upsert payload must be object')
  if (payload.id !== undefined && payload.id !== id) throw new ContractError('task ID mismatch')
  const text = assertString(payload.text, 'task text', {max:70}).trim()
  return validateActivityItem('tasks', id, {
    ...(previous ?? {}),
    ...payload,
    id,
    text,
    done: payload.done === undefined ? previous?.done ?? false : payload.done,
    order: payload.order ?? previous?.order ?? 0,
    revision
  })
}

function applyTaskUpsert(state, delta) {
  const task = normalizeTask(delta.id, delta.payload, state.tasks[delta.id], delta.revision)
  if (delta.revision <= activityRevision(state, 'tasks', delta.id, 'taskTombstones')) return stale(state, delta)
  requireCapacity(state.tasks,delta.id)
  return advanced(state, delta, {tasks: {...state.tasks, [delta.id]: task}})
}

function applyTaskDelete(state, delta) {
  if (delta.revision <= activityRevision(state, 'tasks', delta.id, 'taskTombstones')) return stale(state, delta)
  const tasks = {...state.tasks}
  delete tasks[delta.id]
  return advanced(state, delta, {tasks, taskTombstones: {...state.taskTombstones, [delta.id]: delta.revision}})
}

function applyNoticeAdded(state, delta) {
  const notice = delta.payload
  if (!isRecord(notice) || (notice.id !== undefined && notice.id !== delta.id)) throw new ContractError('invalid notice')
  requireCapacity(state.notices,delta.id)
  if (state.notices[delta.id]) return stale(state, delta, 'duplicate_notice')
  return advanced(state, delta, {
    notices: {
      ...state.notices,
      [delta.id]: validateActivityItem('notices', delta.id, {
        ...notice,
        id: delta.id,
        revision: delta.revision,
        order: notice.order ?? delta.seq,
        severity: notice.severity ?? 'info',
        read: notice.read ?? false,
        dismissed: false
      })
    }
  })
}

function applyNoticeAcked(state, delta) {
  const current = state.notices[delta.id]
  if (!current) return stale(state, delta, 'unknown_notice')
  if (delta.revision <= (current.revision ?? -1)) return stale(state, delta)
  return advanced(state, delta, {
    notices: {...state.notices, [delta.id]: {...current, revision:delta.revision, read:true, dismissed:true}}
  })
}

function applySuggestionUpserted(state, delta) {
  const suggestion = delta.payload
  if (!isRecord(suggestion) || (suggestion.id !== undefined && suggestion.id !== delta.id)) throw new ContractError('invalid suggestion')
  validateActivityItem('suggestions', delta.id, {...suggestion, id:delta.id})
  if (delta.revision <= activityRevision(state,'suggestions',delta.id,'suggestionTombstones')) return stale(state, delta)
  requireCapacity(state.suggestions,delta.id)
  return advanced(state, delta, {
    suggestions: {
      ...state.suggestions,
      [delta.id]: {...suggestion, id: delta.id, revision: delta.revision, expired: false}
    }
  })
}

function applySuggestionExpired(state, delta) {
  if (delta.revision <= activityRevision(state,'suggestions',delta.id,'suggestionTombstones')) return stale(state, delta)
  const suggestions = {...state.suggestions}
  delete suggestions[delta.id]
  return advanced(state, delta, {
    suggestions,
    suggestionTombstones: {...state.suggestionTombstones, [delta.id]:delta.revision}
  })
}

function applyCommandUpdated(state, delta) {
  const commandId = delta.commandId ?? delta.id
  const payload = delta.payload
  if (!isRecord(payload)) throw new ContractError('command.updated payload must be object')
  if (commandId !== delta.id || (payload.id !== undefined && payload.id !== commandId))
    throw new ContractError('command receipt ID mismatch')
  const next = resolveCommandReceipt(state, {...payload, id:commandId})
  return next === state ? stale(state,delta,'stale_receipt') : advanced(next, delta)
}

function applyGatewayHealth(state, delta) {
  const payload = delta.payload
  if (!isRecord(payload)) throw new ContractError('gateway.health payload must be object')
  if (typeof payload.connected !== 'boolean') throw new ContractError('gateway.health connected must be boolean')
  if (payload.lastContactAt !== undefined) assertInstant(payload.lastContactAt, 'gateway.health.lastContactAt')
  if (payload.modelVersion !== undefined) assertString(payload.modelVersion, 'gateway.health.modelVersion', {max: 128})
  return advanced(state, delta, {
    connected: payload.connected,
    health: {...payload, at: delta.at},
    modelVersion: payload.modelVersion ?? state.modelVersion,
    status: payload.connected ? 'ready' : 'offline',
    writable: payload.connected && state.writeAllowed
  })
}

function applySceneProgress(state, delta) {
  if (!isRecord(delta.payload)) throw new ContractError('scene.progress payload must be object')
  if (delta.revision <= (state.sceneRuns[delta.id]?.revision ?? -1)) return stale(state, delta)
  requireCapacity(state.sceneRuns,delta.id)
  return advanced(state, delta, {sceneRuns: {...state.sceneRuns, [delta.id]: {...delta.payload, revision:delta.revision, at:delta.at}}})
}

const handlers = {
  'entity.reported': applyEntityReported,
  'entity.deleted': applyEntityDeleted,
  'catalog.delete': applyEntityDeleted,
  'catalog.upsert': applyCatalogUpsert,
  'power.sample': applyPowerSample,
  'energy.bucket': applyEnergyBucket,
  'forecast.replace': applyForecastReplace,
  'calendar.upsert': applyCalendarUpsert,
  'calendar.delete': applyCalendarDelete,
  'task.upsert': applyTaskUpsert,
  'task.delete': applyTaskDelete,
  'notice.add': applyNoticeAdded,
  'notice.ack': applyNoticeAcked,
  'suggestion.upsert': applySuggestionUpserted,
  'suggestion.expire': applySuggestionExpired,
  'command.updated': applyCommandUpdated,
  'gateway.health': applyGatewayHealth,
  'scene.progress': applySceneProgress
}

export function reduceDelta(state, unknownDelta) {
  if (!state.cursor) return resync(state, 'missing_snapshot')
  if (state.needsResync) return {state, accepted: false, reason: 'resync_pending', resync: true}
  let delta
  try {
    delta = decodeDelta(unknownDelta)
  } catch {
    return resync(state, 'malformed')
  }
  if (delta.epoch !== state.cursor.epoch) return resync(state, 'epoch')
  if (delta.seq <= state.cursor.seq) return {state, accepted: false, reason: 'duplicate', resync: false}
  if (delta.seq !== state.cursor.seq + 1) return resync(state, 'gap')
  if (!REQUIRED_DELTA_KINDS.includes(delta.kind)) return resync(state, 'unknown_kind')
  try {
    return handlers[delta.kind](state, delta)
  } catch (error) {
    if (error instanceof ContractError || error?.name === 'ContractError') return resync(state, 'malformed')
    throw error
  }
}

export function replayDeltas(state, deltas) {
  let current = state
  const results = []
  for (const delta of deltas) {
    const result = reduceDelta(current, delta)
    results.push(result)
    current = result.state
    if (result.resync) break
  }
  return {state: current, results}
}

// Local fixture activity edits use the same state shape but do not pretend to
// be physical commands. Live persistence is supplied by the next milestone.
export function upsertLocalTask(state, {id, text, done, order, dueDate = null}) {
  assertId(id, 'task.id')
  requireCapacity(state.tasks, id)
  const previous = state.tasks[id]
  const revision = (previous?.revision ?? 0) + 1
  const task = normalizeTask(id, {text, done, order, dueDate}, previous, revision)
  return {...state, tasks: {...state.tasks, [id]: task}}
}

export function toggleLocalTask(state, id) {
  const task = state.tasks[id]
  if (!task) return state
  return upsertLocalTask(state, {...task, done: !task.done})
}

export function dismissLocalNotice(state, id) {
  const notice = state.notices[id]
  if (!notice) return state
  return {...state, notices: {...state.notices, [id]: {...notice, read: true, dismissed: true}}}
}

export function appendLocalNotice(state, {id, text, severity = 'info'}) {
  assertId(id, 'notice.id')
  assertString(text, 'notice.text', {max: 512})
  const nextOrder = Math.max(0, ...Object.values(state.notices).map(notice => notice.order ?? 0)) + 1
  const notices = {...state.notices, [id]: {id, text, order: nextOrder, severity, read: false, dismissed: false}}
  const active = Object.values(notices).filter(notice => !notice.dismissed)
    .sort((a, b) => (b.order ?? 0) - (a.order ?? 0))
  for (const staleNotice of active.slice(8)) delete notices[staleNotice.id]
  return {...state, notices}
}

export function markCommandPending(state, command) {
  return {
    ...state,
    pendingCommands: {...state.pendingCommands, [command.id]: {command, status: 'pending'}}
  }
}

// Both transport replies and stream updates use this ordering. In particular
// an HTTP acceptance arriving after a reported result must not reopen it.
const progress = {accepted:0, sent:1, unknown:2, unverified:3, confirmed:4, rejected:4}
export function resolveCommandReceipt(state, receipt) {
  validateReceipt(receipt)
  const previous = state.receipts[receipt.id]
  if (previous && (progress[previous.status] === 4 || progress[previous.status] > progress[receipt.status] ||
      (receipt.resultRevision !== undefined && receipt.resultRevision < previous.resultRevision))) return state
  if (previous?.resultRevision !== undefined && receipt.resultRevision === undefined)
    receipt = {...receipt, resultRevision:previous.resultRevision}
  let pendingCommands = state.pendingCommands
  if (pendingCommands[receipt.id]) {
    pendingCommands = {...pendingCommands}
    if (progress[receipt.status] >= 2) delete pendingCommands[receipt.id]
    else pendingCommands[receipt.id] = {...pendingCommands[receipt.id], receipt}
  }
  return {...state, pendingCommands, receipts:{...state.receipts, [receipt.id]:receipt}}
}

export function energyTotals(energy) {
  return energy.reduce((totals, bucket) => ({
    importWh: totals.importWh + bucket.importWh,
    solarWh: totals.solarWh + bucket.solarWh,
    exportWh: totals.exportWh - bucket.exportWh
  }), {importWh: 0, solarWh: 0, exportWh: 0})
}

