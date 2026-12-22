import {
  ContractError,
  assertId,
  decodeReceipt,
  validateCommand,
  validateCursor
} from './contracts.js'
import {assertHomeGateway, commandBlock} from './gateway.js'
import {cloneSnapshot, createFixtureSnapshot} from './fixtures.js'
import {applySnapshot, createEmptyState, reduceDelta} from './reducer.js'

function checkAbort(signal) {
  signal?.throwIfAborted()
}

function sameBody(a, b) {
  // The validated argument values are primitives. Wire member order is not
  // part of the idempotency key.
  return a.entityId === b.entityId && a.op === b.op && a.expectedRevision === b.expectedRevision &&
    a.expiresAt === b.expiresAt && Object.keys(a.args).length === Object.keys(b.args).length &&
    Object.keys(a.args).every(key => a.args[key] === b.args[key])
}

/**
 * In-memory HomeGateway. Mutations apply through the same ordered reducer as
 * replayed deltas, and subscribe() replays its retained journal before live
 * delivery. No network, credentials or real home data are involved.
 */
export function createFixtureGateway({
  now = '2026-12-22T14:45:00Z',
  epoch = 'fixture-e1',
  snapshot: providedSnapshot = null,
  clock = Date.now,
  replay = []
} = {}) {
  const initial = providedSnapshot ? cloneSnapshot(providedSnapshot) : createFixtureSnapshot({now, epoch})
  let state = applySnapshot(createEmptyState(), initial)
  const started = clock()
  const origin = Date.parse(initial.serverTime)
  let latest = origin
  const journal = []
  let journalBytes = 0
  const receipts = new Map()
  const listeners = new Set()
  const maxJournalEvents = 2000
  const maxJournalBytes = 2 * 1024 * 1024

  // Many actions in one scene share an instant. Event order comes exclusively
  // from the cursor, not an artificial one-second advance per command.
  const currentTime = () => Math.max(latest, origin + (clock() - started))
  const timestamp = () => new Date(currentTime()).toISOString()

  function drain(listener) {
    if (listener.delivering) return
    listener.delivering = true
    try {
      while (listeners.has(listener) && listener.seq < state.cursor.seq) {
        const next = journal.length && journal[listener.seq + 1 - journal[0].seq]
        if (!next) {
          listeners.delete(listener)
          listener.onGap()
          return
        }
        listener.seq = next.seq
        listener.onDelta(structuredClone(next))
      }
    } finally {
      listener.delivering = false
    }
  }

  function appendRecorded(delta, notify = false) {
    const result = reduceDelta(state, delta)
    if (result.resync) throw new ContractError('Cannot replay delta: ' + result.reason)
    if (!result.accepted) return
    state = result.state
    journal.push(delta)
    journalBytes += new Blob([JSON.stringify(delta)]).size
    while (journal.length > maxJournalEvents || journalBytes > maxJournalBytes) {
      journalBytes -= new Blob([JSON.stringify(journal.shift())]).size
    }
    latest = Math.max(latest, Date.parse(delta.at))
    if (notify) for (const listener of listeners) drain(listener)
  }

  for (const delta of replay) appendRecorded(structuredClone(delta))

  function emit(kind, id, payload, {revision = 0, commandId, at = timestamp()} = {}) {
    return appendRecorded({v: 1, epoch: state.cursor.epoch, seq: state.cursor.seq + 1, kind, id, revision, at, commandId, payload}, true)
  }

  function currentSnapshot() {
    return cloneSnapshot({
      v: 1,
      cursor: {...state.cursor},
      serverTime: timestamp(),
      timeZone: state.timeZone,
      modelVersion: state.modelVersion,
      zones: state.zones,
      entities: state.entities,
      bindingsByZone: state.bindingsByZone,
      powerSamples: state.powerSamples,
      energy: state.energy,
      forecast: state.forecast,
      events: state.events,
      tasks: state.tasks,
      notices: state.notices,
      suggestions: state.suggestions,
      scenes: state.scenes,
      connected: state.connected
    })
  }

  function rejectedReceipt(command, reason, at = timestamp(), resultRevision) {
    const receipt = {id: command.id, status: 'rejected', updatedAt: at, reason}
    if (resultRevision !== undefined) receipt.resultRevision = resultRevision
    receipts.set(command.id, {receipt, body: structuredClone(command)})
    return receipt
  }

  async function snapshot(signal) {
    checkAbort(signal)
    return currentSnapshot()
  }

  function subscribe(after, onDelta, onGap) {
    const cursor = validateCursor(after, 'after')
    if (typeof onDelta !== 'function' || typeof onGap !== 'function')
      throw new TypeError('subscribe needs onDelta and onGap callbacks')
    const firstRetained = journal[0]?.seq ?? state.cursor.seq + 1
    if (cursor.epoch !== state.cursor.epoch || cursor.seq > state.cursor.seq || cursor.seq + 1 < firstRetained) {
      onGap()
      return () => {}
    }
    const listener = {onDelta, onGap, seq:cursor.seq, delivering:false}
    listeners.add(listener)
    drain(listener)
    return () => listeners.delete(listener)
  }

  async function submit(command, signal) {
    checkAbort(signal)
    validateCommand(command)
    const previous = receipts.get(command.id)
    if (previous || state.receipts[command.id]) {
      if (previous && sameBody(previous.body, command)) return structuredClone(previous.receipt)
      // A changed body under an existing idempotency key is a conflict and
      // never causes another physical action.
      return {id: command.id, status: 'rejected', updatedAt: timestamp(), reason: 'idempotency_conflict'}
    }
    const entity = state.entities[command.entityId]
    const blocked = commandBlock(state, entity, command.op, command.args)
    if (blocked) return structuredClone(rejectedReceipt(command, blocked, timestamp(), entity?.revision))
    if (command.expectedRevision !== entity.revision)
      return structuredClone(rejectedReceipt(command, 'revision_conflict', timestamp(), entity.revision))
    const at = timestamp()
    if (Date.parse(command.expiresAt) <= Date.parse(at)) return structuredClone(rejectedReceipt(command, 'expired', at, entity.revision))
    const value = {...entity.reported.value}
    if (command.op === 'light.set') {
      value.brightnessPct = command.args.brightnessPct
      value.on = value.brightnessPct > 0
    } else if (command.op === 'cover.set') {
      value.percentOpen = command.args.percentOpen
      value.moving = false
    } else if (command.op === 'cover.stop') {
      value.moving = false
    } else if (command.op === 'climate.set') {
      Object.assign(value, command.args)
    }
    const revision = entity.revision + 1
    const receipt = {
      id: command.id,
      status: 'confirmed',
      updatedAt: at,
      resultRevision: revision
    }
    // Reserve identity before any synchronous listener can retry the request.
    receipts.set(command.id, {receipt, body:structuredClone(command)})
    emit('entity.reported', entity.id, {
      ...value,
      quality: entity.reported.quality,
      observedAt: at
    }, {revision, commandId: command.id, at})
    emit('command.updated', command.id, receipt, {revision, commandId: command.id, at})
    return structuredClone(receipt)
  }

  async function status(id, signal) {
    checkAbort(signal)
    assertId(id, 'command ID')
    const stored = receipts.get(id)?.receipt ?? state.receipts[id]
    if (!stored) return {id, status:'unknown', updatedAt:timestamp(), reason:'not_found'}
    return decodeReceipt(structuredClone(stored))
  }

  const gateway = {
    kind: 'fixture',
    snapshot,
    subscribe,
    submit,
    status,
    // Fixture-only inspection/replay helpers; not required by HomeGateway.
    getSnapshotSync: currentSnapshot,
    currentTime,
    journal: () => structuredClone(journal),
    cursor: () => ({...state.cursor}),
    setConnected(connected) {
      const at = timestamp()
      emit('gateway.health', 'gateway', {connected, lastContactAt: at, modelVersion: state.modelVersion}, {at})
    }
  }
  return assertHomeGateway(gateway)
}

// Build a memory gateway from a recorded snapshot and journal. subscribe()
// exposes the same replay path as a live fixture gateway.
export function createReplayGateway({snapshot, deltas = []}) {
  return createFixtureGateway({snapshot, replay: deltas})
}
