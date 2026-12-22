import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {createFixtureSnapshot} from '../src/lib/domain/fixtures.js'
import {createFixtureGateway, createReplayGateway} from '../src/lib/domain/fixtureGateway.js'
import {applySnapshot, createEmptyState, markCommandPending, reduceDelta, resolveCommandReceipt} from '../src/lib/domain/reducer.js'
import {validateSnapshot} from '../src/lib/domain/contracts.js'
import {sensorForZone} from '../src/lib/domain/viewModel.js'

const at = '2026-12-22T14:45:00Z'
const command = {id: 'try-1', entityId: 'light.living', expectedRevision: 1, op: 'light.set', args: {brightnessPct: 35}, expiresAt: '2026-12-22T14:45:10Z'}
const initial = () => applySnapshot(createEmptyState(), createFixtureSnapshot())
function event(state, kind, id, revision, payload) {
  return {v: 1, ...state.cursor, seq: state.cursor.seq + 1, kind, id, revision, at, payload}
}

test('cross-zone or cross-capability bindings cannot redirect controls, even in a catalog update', () => {
  for (const badTarget of ['light.dining','cover.living']) {
    const snapshot = createFixtureSnapshot()
    snapshot.bindingsByZone['ground.living'].lightId = badTarget
    assert.throws(() => validateSnapshot(snapshot), /binding/)
    const state = initial()
    const entity = {...state.entities['light.living'], revision: 2}
    const result = reduceDelta(state, event(state, 'catalog.upsert', entity.id, 2, {entity, binding: {lightId: badTarget}}))
    assert.equal(result.reason, 'malformed')
    assert.equal(result.state.writable, false)
    assert.equal(result.state.bindingsByZone['ground.living'].lightId, entity.id)
  }
})

test('malformed telemetry and activity cannot corrupt the last confirmed state', () => {
  const state = initial()
  for (const delta of [
    event(state, 'entity.reported', 'light.living', 2, {brightnessPct: 101, observedAt: at, quality: 'ok'}),
    event(state, 'entity.reported', 'cover.living', 2, {percentOpen: NaN, observedAt: at, quality: 'ok'}),
    event(state, 'entity.reported', 'climate.living', 2, {mode: 'both', targetC: 23, observedAt: at, quality: 'ok'}),
    event(state, 'entity.reported', 'sensor.living.th', 2, {humidityPct: 110, observedAt: at, quality: 'ok'}),
    event(state, 'calendar.upsert', 'see', 2, {id:'see', title:'Wrong date', date:'2026-02-29'}),
    event(state, 'task.upsert', 'task.new', 2, {text: {}, done: false}),
    event(state, 'task.upsert', '__proto__', 2, {text:'bad key'}),
    event(state, 'command.updated', 'wrong', 2, {id:'other', status:'confirmed', updatedAt:at})
  ]) {
    const result = reduceDelta(state, delta)
    assert.equal(result.reason, 'malformed', delta.kind)
    assert.strictEqual(result.state.cursor, state.cursor)
    assert.strictEqual(result.state.entities, state.entities)
  }
  const missing = reduceDelta(state, event(state, 'entity.reported', 'sensor.living.th', 2,
    {temperatureC: 22, humidityPct: 40, quality: 'error', observedAt: at}))
  assert.equal(sensorForZone(missing.state, 'ground.living').temperatureC, null)
})

test('equal revisions cannot delete or rewrite data; same-epoch snapshots retain deletion history', () => {
  const state = initial()
  const light = state.entities['light.living']
  const equal = reduceDelta(state, event(state, 'catalog.delete', light.id, 1, {})).state
  assert.strictEqual(equal.entities[light.id], light)
  const deleted = reduceDelta(equal, event(equal, 'catalog.delete', light.id, 5, {})).state
  const recovered = applySnapshot(deleted, {...createFixtureSnapshot(), cursor: deleted.cursor,
    entities: deleted.entities, bindingsByZone: deleted.bindingsByZone})
  const old = reduceDelta(recovered, event(recovered, 'catalog.upsert', light.id, 3, {entity:{...light, revision:3}}))
  assert.equal(old.state.entities[light.id], undefined)
  assert.equal(old.state.cursor.seq, deleted.cursor.seq + 1)
  const reset = applySnapshot(old.state, createFixtureSnapshot({epoch:'fresh'}))
  assert.equal(reset.tombstones[light.id], undefined)
  assert.equal(reset.entities[light.id].revision, 1)
  const first = reset.energy[0]
  const same = reduceDelta(reset, event(reset, 'energy.bucket', first.id, 1, {...first, solarWh: 999})).state
  assert.strictEqual(same.energy, reset.energy)
  const corrected = reduceDelta(same, event(same, 'energy.bucket', first.id, 2,
    {...first, startUtc: first.startUtc.replace('.000Z','Z'), revision: 2, solarWh: 999})).state
  assert.equal(corrected.energy[0].solarWh, 999)
  assert.equal(corrected.energy.length, reset.energy.length)
})

test('an accepted response is pending, and late responses cannot undo a confirmed stream receipt', () => {
  const pending = markCommandPending(initial(), command)
  const accepted = {id: command.id, status: 'accepted', updatedAt: at}
  const sent = resolveCommandReceipt(pending, accepted)
  assert.equal(sent.pendingCommands[command.id].command.entityId, 'light.living')
  const confirmed = {...accepted, status:'confirmed', resultRevision:2}
  const complete = reduceDelta(sent, event(sent,'command.updated',command.id,2,confirmed)).state
  assert.equal(complete.pendingCommands[command.id], undefined)
  const late = resolveCommandReceipt(complete, accepted)
  const replay = reduceDelta(late, event(late,'command.updated',command.id,1,accepted)).state
  assert.deepEqual(replay.receipts[command.id], confirmed)
  assert.equal(replay.cursor.seq, 2)
})

test('retry during report delivery is idempotent regardless of key order; replay recovers status by ID', async () => {
  const gateway = createFixtureGateway()
  const base = await gateway.snapshot()
  let retry
  gateway.subscribe(base.cursor, delta => {
    if (delta.kind === 'entity.reported') retry = gateway.submit({args: {brightnessPct:35}, ...command})
  }, () => assert.fail('unexpected gap'))
  const receipt = await gateway.submit(command)
  assert.deepEqual(await retry, receipt)
  const events = gateway.journal()
  const replay = createReplayGateway({snapshot:base, deltas: [events[0], ...events]})
  assert.deepEqual(await replay.status(command.id), receipt)
  assert.deepEqual(replay.journal().map(e => e.seq), [1,2])
  const restored = createFixtureGateway({snapshot:await gateway.snapshot()})
  let gaps = 0
  restored.subscribe(base.cursor, () => assert.fail('missing replay history'), () => gaps++)
  assert.equal(gaps, 1)
})

test('replay transitions to ordered live delivery even when a listener submits during catch-up', async () => {
  const gateway = createFixtureGateway()
  const after = gateway.cursor()
  await gateway.submit(command)
  const seq = []
  let next
  const stop = gateway.subscribe(after, delta => {
    seq.push(delta.seq)
    if (delta.seq === 1) next = gateway.submit({...command, id:'try-2', expectedRevision: 2, args:{brightnessPct:40}})
  }, () => assert.fail('unexpected gap'))
  await next
  stop()
  assert.deepEqual(seq, [1,2,3,4])
})

test('disconnected, stale, unbound and out-of-step requests do not change reports', async () => {
  const snapshot = createFixtureSnapshot()
  snapshot.entities['light.dining'].reported.quality = 'stale'
  delete snapshot.bindingsByZone['ground.kitchen'].lightId
  const gateway = createFixtureGateway({snapshot})
  gateway.setConnected(false)
  assert.equal((await gateway.submit(command)).status, 'rejected')
  gateway.setConnected(true)
  for (const change of [
    {id:'stale', entityId:'light.dining'}, {id:'orphan', entityId:'light.kitchen'},
    {id:'step', entityId:'climate.living', op:'climate.set', args:{targetC:19.2}},
    {id:'expired', expiresAt:at}
  ]) assert.equal((await gateway.submit({...command,...change})).status, 'rejected')
  assert.deepEqual((await gateway.snapshot()).entities, snapshot.entities)
  assert.equal((await gateway.submit({...command, id:'recovered'})).status, 'confirmed')
})
