import test from 'node:test'
import assert from 'node:assert/strict'
import {
  BINDINGS_BY_ZONE,
  ENTITY_DEF_BY_ID,
  LEVEL_IDS,
  ZONES_BY_LEVEL,
  ZONE_IDS_BY_LEGACY_INDEX,
  climateEntityId,
  legacyIndexForZoneId,
  lightEntityId,
  zoneIdForLegacyIndex
} from '../src/lib/domain/ids.js'
import {createFixtureSnapshot} from '../src/lib/domain/fixtures.js'
import {validateSnapshot} from '../src/lib/domain/contracts.js'
import {applySnapshot, createEmptyState, reduceDelta, replayDeltas} from '../src/lib/domain/reducer.js'
import {assertHomeGateway} from '../src/lib/domain/gateway.js'
import {createFixtureGateway, createReplayGateway} from '../src/lib/domain/fixtureGateway.js'
import {bindingForZone, buildEnergyView, flowValue} from '../src/lib/domain/viewModel.js'

function initialState() {
  return applySnapshot(createEmptyState(), createFixtureSnapshot())
}

function deltaFor(state, overrides = {}) {
  return {
    v: 1,
    epoch: state.cursor.epoch,
    seq: state.cursor.seq + 1,
    kind: 'entity.reported',
    id: 'light.living',
    revision: 2,
    at: '2026-12-22T14:46:00Z',
    payload: {brightnessPct: 35, on: true, quality: 'ok', observedAt: '2026-12-22T14:46:00Z'},
    ...overrides
  }
}

test('14 legacy zone indices map once to unique stable IDs and separate bindings', () => {
  assert.equal(ZONE_IDS_BY_LEGACY_INDEX.length, 14)
  assert.equal(new Set(ZONE_IDS_BY_LEGACY_INDEX).size, 14)
  assert.deepEqual(ZONE_IDS_BY_LEGACY_INDEX.map((_, index) => zoneIdForLegacyIndex(index)), ZONE_IDS_BY_LEGACY_INDEX)
  for (const [index, zoneId] of ZONE_IDS_BY_LEGACY_INDEX.entries()) {
    assert.equal(legacyIndexForZoneId(zoneId), index)
    assert.equal(ZONE_IDS_BY_LEGACY_INDEX[index], zoneId)
  }
  assert.equal(zoneIdForLegacyIndex(0), 'ground.living')
  assert.equal(zoneIdForLegacyIndex(11), 'outside.solar')
  assert.equal(zoneIdForLegacyIndex(13), 'outside.porch')
  assert.deepEqual(LEVEL_IDS, ['outside', 'ground', 'upstairs', 'basement'])
  assert.deepEqual(Object.values(ZONES_BY_LEVEL).map(ids => ids.length), [3, 6, 3, 2])

  const snapshot = createFixtureSnapshot()
  assert.equal(Object.keys(snapshot.zones).length, 14)
  assert.notStrictEqual(snapshot.entities, snapshot.bindingsByZone)
  for (const [zoneId, binding] of Object.entries(snapshot.bindingsByZone)) {
    assert.ok(snapshot.zones[zoneId], zoneId)
    for (const key of ['lightId', 'coverId', 'climateId', 'sensorId', 'solarId']) {
      if (binding[key]) assert.ok(snapshot.entities[binding[key]], binding[key])
    }
  }
  assert.deepEqual(BINDINGS_BY_ZONE['ground.living'], {
    zoneId: 'ground.living',
    lightId: 'light.living',
    coverId: 'cover.living',
    climateId: 'climate.living',
    sensorId: 'sensor.living.th'
  })
  assert.equal(lightEntityId('outside.solar'), null)
  assert.equal(climateEntityId('outside.solar'), null)
  assert.equal(BINDINGS_BY_ZONE['outside.solar'].solarId, 'solar.array')
  assert.equal(ENTITY_DEF_BY_ID['light.living'].zoneId, 'ground.living')

  // Reordering zone records cannot redirect an action to another entity.
  const reordered = Object.fromEntries(Object.entries(snapshot.zones).reverse())
  assert.equal(bindingForZone({zones: reordered, bindingsByZone: snapshot.bindingsByZone}, 'ground.living').lightId, 'light.living')
  assert.throws(() => zoneIdForLegacyIndex(14), RangeError)
  assert.throws(() => legacyIndexForZoneId('0'), RangeError)
})

test('fixture snapshot validates and energy projection preserves signed totals', () => {
  const snapshot = createFixtureSnapshot()
  assert.equal(validateSnapshot(snapshot), snapshot)
  const view = buildEnergyView(applySnapshot(createEmptyState(), snapshot))
  assert.deepEqual(view.totals, {importWh: 6460, solarWh: 11910, exportWh: -5350})
  const noon = view.intervals.find(interval => interval.startLabel === '12:00')
  assert.equal(noon.importWh, 0)
  assert.equal(noon.solarWh, 2580)
  assert.equal(noon.exportWh, -840)
  assert.equal(noon.consumedWh, 1740)
  assert.deepEqual(noon.stack, [0, 2580, -840])
  assert.equal(flowValue(view.totals.exportWh, true), '−5.35')
  assert.equal(flowValue(0, true), '0.00')

  const invalid = createFixtureSnapshot()
  invalid.forecast[1].date = invalid.forecast[0].date
  assert.throws(() => validateSnapshot(invalid), /duplicate forecast date/)
})

test('reducer applies contiguous events, discards duplicates and pauses on gaps', () => {
  const state = initialState()
  const first = reduceDelta(state, deltaFor(state))
  assert.equal(first.accepted, true)
  assert.equal(first.resync, false)
  assert.equal(first.state.cursor.seq, 1)
  assert.equal(first.state.entities['light.living'].reported.value.brightnessPct, 35)
  assert.equal(first.state.entities['light.living'].revision, 2)

  const duplicate = reduceDelta(first.state, deltaFor(state))
  assert.equal(duplicate.accepted, false)
  assert.equal(duplicate.reason, 'duplicate')
  assert.strictEqual(duplicate.state, first.state)

  const older = reduceDelta(first.state, deltaFor(state, {seq: 0}))
  assert.equal(older.reason, 'duplicate')

  const gap = reduceDelta(first.state, deltaFor(state, {seq: 3, revision: 3, payload: {brightnessPct: 90}}))
  assert.equal(gap.accepted, false)
  assert.equal(gap.reason, 'gap')
  assert.equal(gap.resync, true)
  assert.equal(gap.state.needsResync, true)
  assert.equal(gap.state.writable, false)
  assert.equal(gap.state.cursor.seq, 1)
  assert.equal(gap.state.entities['light.living'].reported.value.brightnessPct, 35)

  const paused = reduceDelta(gap.state, deltaFor(state, {seq: 2}))
  assert.equal(paused.reason, 'resync_pending')
  const recovered = applySnapshot(gap.state, createFixtureSnapshot())
  assert.equal(recovered.needsResync, false)
  assert.equal(recovered.writable, true)
  assert.equal(recovered.cursor.seq, 0)
})

test('reducer requires a fresh snapshot for epoch, malformed and unknown events', () => {
  const state = initialState()
  assert.equal(reduceDelta(state, deltaFor(state, {epoch: 'another-epoch'})).reason, 'epoch')
  assert.equal(reduceDelta(state, deltaFor(state, {kind: 'future.required'})).reason, 'unknown_kind')
  assert.equal(reduceDelta(state, deltaFor(state, {payload: null})).reason, 'malformed')
  assert.equal(reduceDelta(state, {...deltaFor(state), v: 2}).reason, 'malformed')
  assert.equal(state.cursor.seq, 0)
})

test('stale revisions cannot roll back state or resurrect a tombstoned entity', () => {
  let state = initialState()
  const newer = reduceDelta(state, deltaFor(state, {
    revision: 19,
    payload: {brightnessPct: 35, observedAt: '2026-12-22T14:46:00Z', quality: 'ok'}
  }))
  assert.equal(newer.reason, 'applied')
  state = newer.state
  const stale = reduceDelta(state, deltaFor(state, {
    revision: 18,
    payload: {brightnessPct: 90, observedAt: '2026-12-22T14:47:00Z', quality: 'ok'}
  }))
  assert.equal(stale.accepted, true)
  assert.equal(stale.reason, 'stale_revision')
  assert.equal(stale.state.cursor.seq, 2)
  assert.equal(stale.state.entities['light.living'].revision, 19)
  assert.equal(stale.state.entities['light.living'].reported.value.brightnessPct, 35)
  state = stale.state

  const deleted = reduceDelta(state, deltaFor(state, {kind: 'entity.deleted', revision: 20, payload: {}}))
  assert.equal(deleted.accepted, true)
  assert.equal(deleted.state.entities['light.living'], undefined)
  assert.equal(deleted.state.tombstones['light.living'], 20)
  assert.equal(deleted.state.bindingsByZone['ground.living'].lightId, undefined)
  state = deleted.state

  const resurrection = reduceDelta(state, deltaFor(state, {
    revision: 19,
    payload: {brightnessPct: 99, observedAt: '2026-12-22T14:48:00Z', quality: 'ok'}
  }))
  assert.equal(resurrection.accepted, true)
  assert.equal(resurrection.reason, 'tombstoned')
  assert.equal(resurrection.state.cursor.seq, 4)
  assert.equal(resurrection.state.entities['light.living'], undefined)

  const genuinelyNew = reduceDelta(resurrection.state, deltaFor(resurrection.state, {
    kind: 'catalog.upsert',
    revision: 21,
    payload: {
      entity: {
        id: 'light.living',
        kind: 'light',
        zoneId: 'ground.living',
        revision: 21,
        capabilities: ENTITY_DEF_BY_ID['light.living'].capabilities,
        reported: {
          value: {brightnessPct: 10, on: true},
          observedAt: '2026-12-22T14:49:00Z',
          quality: 'ok'
        }
      },
      binding: {lightId: 'light.living'}
    }
  }))
  assert.equal(genuinelyNew.reason, 'applied')
  assert.equal(genuinelyNew.state.entities['light.living'].revision, 21)
  assert.equal(genuinelyNew.state.entities['light.living'].reported.value.brightnessPct, 10)
  assert.equal(genuinelyNew.state.bindingsByZone['ground.living'].lightId, 'light.living')
})

test('energy corrections upsert by start instant and replay stops at a gap', () => {
  const state = initialState()
  const bucket = state.energy.find(item => item.startUtc === '2026-12-22T11:00:00.000Z')
  const corrected = {...bucket, revision: 2, solarWh: 2600, exportWh: 900}
  const firstDelta = deltaFor(state, {kind: 'energy.bucket', id: bucket.id, revision: 2, payload: corrected})
  const applied = reduceDelta(state, firstDelta)
  assert.equal(applied.accepted, true)
  assert.equal(applied.state.energy.find(item => item.startUtc === bucket.startUtc).solarWh, 2600)

  const stale = reduceDelta(applied.state, deltaFor(applied.state, {
    kind: 'energy.bucket', id: bucket.id, revision: 1, payload: {...bucket, solarWh: 1}
  }))
  assert.equal(stale.reason, 'stale_bucket')
  assert.equal(stale.state.energy.find(item => item.startUtc === bucket.startUtc).solarWh, 2600)

  const replayed = replayDeltas(initialState(), [firstDelta, firstDelta, {...firstDelta, seq: 4}])
  assert.deepEqual(replayed.results.map(result => result.reason), ['applied', 'duplicate', 'gap'])
  assert.equal(replayed.state.cursor.seq, 1)
  assert.equal(replayed.state.needsResync, true)
})

test('fixture gateway submits explicit commands, replays its journal and reconciles by ID', async () => {
  const gateway = createFixtureGateway()
  assertHomeGateway(gateway)
  const signal = new AbortController().signal
  const snapshot = await gateway.snapshot(signal)
  assert.equal(snapshot.v, 1)
  assert.equal(snapshot.cursor.seq, 0)

  const received = []
  let gaps = 0
  const unsubscribe = gateway.subscribe(snapshot.cursor, delta => received.push(delta), () => gaps++)
  const command = {
    id: 'demo-c17',
    entityId: 'light.living',
    expectedRevision: 1,
    op: 'light.set',
    args: {brightnessPct: 35},
    expiresAt: '2026-12-22T14:46:00Z'
  }
  const receipt = await gateway.submit(command, signal)
  assert.equal(receipt.status, 'confirmed')
  assert.equal(receipt.resultRevision, 2)
  assert.deepEqual(received.map(delta => delta.kind), ['entity.reported', 'command.updated'])
  assert.deepEqual(received.map(delta => delta.seq), [1, 2])
  assert.equal(received[0].commandId, command.id)
  assert.equal(received[0].payload.brightnessPct, 35)
  assert.equal(gaps, 0)

  const recorded = gateway.journal()
  assert.equal(recorded.length, 2)
  const replayed = []
  const stopReplay = gateway.subscribe(snapshot.cursor, delta => replayed.push(delta), () => gaps++)
  stopReplay()
  assert.deepEqual(replayed, received)

  const duplicateReceipt = await gateway.submit(command, signal)
  assert.deepEqual(duplicateReceipt, receipt)
  assert.equal(gateway.journal().length, 2, 'idempotent retry must not emit another action')
  const conflict = await gateway.submit({...command, args: {brightnessPct: 40}}, signal)
  assert.equal(conflict.status, 'rejected')
  assert.equal(conflict.reason, 'idempotency_conflict')
  assert.equal(gateway.journal().length, 2)
  assert.deepEqual(await gateway.status(command.id, signal), receipt)

  const replayGateway = createReplayGateway({snapshot, deltas: recorded})
  assert.equal(replayGateway.getSnapshotSync().entities['light.living'].revision, 2)
  assert.equal(replayGateway.getSnapshotSync().entities['light.living'].reported.value.brightnessPct, 35)
  const replayedAgain = []
  replayGateway.subscribe(snapshot.cursor, delta => replayedAgain.push(delta), () => gaps++)
  assert.deepEqual(replayedAgain.map(delta => delta.seq), [1, 2])

  unsubscribe()
  const second = {...command, id: 'demo-c18', expectedRevision: 2, args: {brightnessPct: 40}}
  await gateway.submit(second, signal)
  assert.equal(received.length, 2, 'unsubscribed listener must not receive live deltas')
  const solar = {...command, id: 'demo-pv', entityId: 'solar.array', expectedRevision: 1}
  const solarReceipt = await gateway.submit(solar, signal)
  assert.equal(solarReceipt.status, 'rejected')
  assert.equal(solarReceipt.reason, 'unsupported_operation')
  assert.equal(gateway.getSnapshotSync().entities['solar.array'].reported.value.watts, 740)

  const unknown = await gateway.status('missing-command', signal)
  assert.equal(unknown.status, 'unknown')
  const controller = new AbortController()
  controller.abort()
  await assert.rejects(gateway.snapshot(controller.signal), {name: 'AbortError'})
})
