import {beforeAll, afterAll, test} from 'bun:test'
import assert from 'node:assert/strict'
import {createServer} from 'vite'
import {createFixtureGateway} from '../src/lib/domain/fixtureGateway.js'
import {createFixtureSnapshot} from '../src/lib/domain/fixtures.js'
import {buildScenePatch, sceneBrightnessVector} from '../src/lib/domain/scenes.js'
import {buildRendererHome} from '../src/lib/domain/viewModel.js'

let server, HomeSession
beforeAll(async () => {
  server = await createServer({server:{middlewareMode:true,hmr:false},appType:'custom',optimizeDeps:{noDiscovery:true}})
  ;({HomeSession} = await server.ssrLoadModule('/src/lib/session/home.svelte.js'))
})
afterAll(async () => { await server?.close() })

function start(gateway = createFixtureGateway()) {
  const session = new HomeSession({gateway})
  session.start()
  return session
}

test('the live Space opens on the 3D exterior without simulated power and keeps the selected floor during updates', async () => {
  const seed = {...createFixtureSnapshot(), writable:false}
  let update
  const session = start({
    kind:'live', snapshot:async () => seed, getLiveView:() => ({revision:'7', devices:[], activity:[]}),
    subscribe(cursor, onDelta, onGap, onView) { update = onView; return () => {} }
  })
  try {
    assert.equal(session.ui.levelId, 'outside')
    assert.equal(session.ui.selectedZoneId, 'outside.solar')
    assert.equal(session.ui.camera.plan, false)
    assert.equal(session.watts, null)
    session.selectLevel('ground')
    await Promise.resolve()
    session.setPlan(true)
    update({revision:'8',devices:[],activity:[{id:'motion',value:true}]})
    assert.equal(session.ui.levelId, 'ground')
    assert.equal(session.ui.camera.plan, true)
    assert.equal(session.watts, null)
  } finally { session.stop() }
})

test('a live session shows unmapped activity, never gains write authority and rejects stale views', async () => {
  const seed = {...createFixtureSnapshot(), writable:false}
  const listeners = []
  const initial = {revision:'3', devices:[], activity:[]}
  const session = start({
    kind:'live', snapshot:async () => seed, getLiveView:() => initial,
    subscribe(cursor, onDelta, onGap, onView) {
      listeners.push({onDelta, onView})
      return () => {}
    }
  })
  try {
    await Promise.resolve()
    assert.equal(session.liveView.revision, '3')
    const next = {...initial, revision:'4', activity:[{id:'motion',value:true}]}
    listeners[0].onView(next)
    assert.equal(session.liveView.activity[0].value, true)
    listeners[0].onDelta({v:1, epoch:seed.cursor.epoch, seq:seed.cursor.seq+1, kind:'gateway.health',
      id:'gateway', revision:1, at:seed.serverTime, payload:{connected:true}})
    assert.equal(session.domain.writable, false)
    await session.refresh()
    listeners[0].onView(next)
    assert.equal(session.liveView.revision, '3')
  } finally { session.stop() }
})

test('a disconnected stream cannot change the last view and access loss clears it', async () => {
  const seed = createFixtureSnapshot()
  const initial = {revision:'3', devices:[], activity:[], meter:{gridW:-700,loadW:500}}
  let stream, denied = false
  const session = new HomeSession({gateway:{
    kind:'live',
    getSnapshotSync:() => seed,
    getLiveView:() => initial,
    async snapshot() {
      if (denied) throw Object.assign(new Error('denied'), {status:403})
      return seed
    },
    subscribe(cursor, onDelta, onGap, onView) {
      stream = {onGap, onView}
      return () => {}
    }
  }})
  try {
    assert.equal(session.domain.cursor, null)
    session.start()
    await Promise.resolve()
    assert.equal(session.domain.writable, false)
    assert.equal(session.watts, 500)
    assert.equal(session.gridWatts, -700)
    stream.onGap('offline')
    stream.onView({...initial, revision:'4'})
    assert.equal(session.connectionLabel, 'Offline')
    assert.equal(session.watts, null)
    assert.equal(session.gridWatts, null)
    assert.equal(session.meter, null)
    assert.equal(session.liveView.revision, '3')
    denied = true
    await session.refresh()
    stream.onView(initial)
    assert.equal(session.domain.status, 'auth')
    assert.deepEqual(session.domain.entities, {})
    assert.equal(session.liveView, null)
  } finally { session.stop() }
})

test('forecast, agenda, tasks, dropdown and camera gestures stay independent with Lights armed', () => {
  const session = start()
  try {
    session.selectTool('lights')
    session.selectZone('ground.dining')
    session.selectEnergy(session.domain.energy[8].startUtc)
    session.dragCamera({startX:0,clientX:80})
    session.zoomCamera('in')
    session.setPlan(true)
    session.dragCamera({plan:false,startX:0,clientX:250})
    assert.deepEqual(session.ui.camera, {angle:-76,plan:true,zoom:1.25})
    const pose = session.ui.camera
    session.selectAgenda('2026-12-27')
    session.addTask('  Buy apples  ')
    session.toggleTask('task.air-filters')
    session.editTask('task.air-filters','New text')
    const tasks = session.domain.tasks
    session.selectForecast('2026-12-23')
    assert.equal(session.domain.forecast.find(d => d.date === session.ui.forecastDate).condition, 'Showers')
    session.rollForecast(new Date('2026-12-23T23:00:00Z'))
    assert.equal(session.ui.forecastDate, '2026-12-24')
    assert.equal(session.ui.agendaDate, '2026-12-27')
    assert.strictEqual(session.domain.tasks, tasks)
    assert.strictEqual(session.ui.camera, pose)
    assert.equal(session.ui.selectedZoneId, 'ground.dining')
    assert.equal(session.ui.selectedEnergyStartUtc, session.domain.energy[8].startUtc)
    session.selectLevel('outside')
    session.activatePin('outside.solar')
    assert.equal(session.ui.selectedEnergyStartUtc,session.domain.energy[15].startUtc)
    assert.deepEqual(session.gateway.journal(), [])
  } finally { session.stop() }
})

test('replacement and reordered zones cannot reroute the inspector, pin or scene to the old device', async () => {
  const snapshot = createFixtureSnapshot()
  snapshot.zones = Object.fromEntries(Object.entries(snapshot.zones).reverse())
  const replacement = {...snapshot.entities['light.living'], id:'light.new-living'}
  snapshot.entities[replacement.id] = replacement
  snapshot.bindingsByZone['ground.living'].lightId = replacement.id
  const session = start(createFixtureGateway({snapshot, clock:() => 0}))
  try {
    await session.setBrightness('ground.living', 45)
    session.selectTool('lights')
    session.activatePin('ground.living')
    assert.equal(session.domain.entities[replacement.id].reported.value.brightnessPct, 0)
    for (const scene of ['welcome','movie','night','all-off']) {
      await session.applyScene(scene)
      const home = buildRendererHome(session.domain,session.ui)
      assert.deepEqual(home.levels,sceneBrightnessVector(scene))
      assert.equal(home.movie,buildScenePatch(scene).movie)
      assert.equal(session.ui.selectedZoneId,'ground.living')
    }
    assert.equal(session.domain.entities['climate.living'].reported.value.mode, 'off')
    assert.equal(session.domain.entities['light.living'].revision,1)
    assert.equal(session.gateway.journal().some(e => e.id === 'light.living'),false)
  } finally { session.stop() }
})

test('a lost submit response checks the original ID without sending a second command', async () => {
  const fixture = createFixtureGateway()
  const lookups = []
  const session = start({...fixture,
    subscribe(after, onDelta, onGap) {
      return fixture.subscribe(after, delta => { if (delta.kind !== 'command.updated') onDelta(delta) }, onGap)
    },
    async submit(command,signal) {
      await fixture.submit(command,signal)
      throw new Error('lost acknowledgment')
    },
    status(id,signal) { lookups.push(id); return fixture.status(id,signal) }
  })
  try {
    const receipt = await session.setBrightness('ground.living',35)
    assert.equal(receipt.status,'confirmed')
    assert.deepEqual(lookups,[receipt.id])
    assert.equal(session.domain.entities['light.living'].revision,2)
    assert.equal(session.pendingForZone('ground.living'),'')
    assert.deepEqual(fixture.journal().map(e => e.kind),['entity.reported','command.updated'])
  } finally { session.stop() }
})

test('a pending operation blocks repeat taps, is reconciled on refresh and ignores an old connection', async () => {
  const fixture = createFixtureGateway()
  const listeners = []
  const session = start({...fixture,
    subscribe(after, onDelta, onGap) {
      listeners.push({onDelta,onGap})
      return fixture.subscribe(after, delta => { if (delta.kind !== 'command.updated') onDelta(delta) },onGap)
    },
    async submit(command,signal) {
      const result = await fixture.submit(command,signal)
      return {id:result.id, status:'accepted', updatedAt:result.updatedAt}
    }
  })
  try {
    const accepted = await session.setBrightness('ground.living',42)
    assert.equal(accepted.status,'accepted')
    await session.toggleLight('ground.living')
    assert.equal(fixture.cursor().seq,2)
    const refresh = session.refresh()
    assert.equal(session.domain.writable,false)
    await refresh
    assert.equal(session.domain.receipts[accepted.id].status,'confirmed')
    assert.equal(session.domain.writable,true)
    assert.equal(session.pendingForZone('ground.living'),'')
    listeners[0].onDelta({...fixture.journal()[0], seq:3,revision:3,payload:{brightnessPct:99,quality:'ok',observedAt:accepted.updatedAt}})
    assert.equal(session.domain.entities['light.living'].reported.value.brightnessPct,42)
    listeners[1].onGap()
    assert.equal(session.domain.writable,false)
    await session.toggleLight('ground.living')
    assert.equal(fixture.cursor().seq,2)
  } finally { session.stop() }
})

test('the same session recovers from health loss and never actuates a stale or removed lamp', async () => {
  const snapshot = createFixtureSnapshot()
  snapshot.entities['light.dining'].reported.quality = 'stale'
  delete snapshot.bindingsByZone['ground.kitchen'].lightId
  const gateway = createFixtureGateway({snapshot})
  const session = start(gateway)
  try {
    gateway.setConnected(false)
    assert.equal(session.connectionLabel,'Offline')
    await session.applyScene('movie')
    assert.equal(session.ui.movie,false)
    gateway.setConnected(true)
    assert.equal(session.connectionLabel,'Demo')
    session.selectTool('lights')
    session.activatePin('ground.dining')
    session.activatePin('ground.kitchen')
    assert.equal(session.ui.selectedZoneId,'ground.kitchen')
    assert.equal(gateway.cursor().seq,2)
    await session.toggleLight('ground.living')
    assert.equal(session.domain.entities['light.living'].reported.value.brightnessPct,0)
  } finally { session.stop() }
})

test('a device replaced during selection stays unbound until an explicit catalog binding is replayed', async () => {
  const seed = createFixtureSnapshot()
  const old = seed.entities['light.living']
  const replacement = {...old, id:'light.replacement'}
  const base = {v:1, epoch:seed.cursor.epoch, at:seed.serverTime}
  const removed = {...base, seq:1, kind:'catalog.delete', id:old.id, revision:2, payload:{}}
  const added = {...base, seq:2, kind:'catalog.upsert', id:replacement.id, revision:1, payload:{entity:replacement}}
  const bound = {...added,seq:3,revision:2,payload:{entity:{...replacement,revision:2},binding:{lightId:replacement.id}}}
  for (const explicit of [false,true]) {
    const replay = explicit ? [removed,added,bound] : [removed,added]
    // Simulate a snapshot at cursor zero followed by catalog changes before
    // the initial subscription is opened.
    const fixture = createFixtureGateway({snapshot:seed,replay})
    const session = new HomeSession({gateway:{...fixture,getSnapshotSync:() => seed}})
    session.selectZone('ground.living')
    session.selectTool('lights')
    session.start()
    try {
      await session.activatePin('ground.living')
      assert.equal(session.ui.selectedZoneId, 'ground.living')
      assert.equal(session.domain.entities[old.id], undefined)
      const reports = fixture.journal().filter(delta => delta.kind === 'entity.reported')
      assert.deepEqual(reports.map(delta => delta.id),explicit ? [replacement.id] : [])
    } finally { session.stop() }
  }
})
