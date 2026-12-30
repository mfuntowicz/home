import test from 'node:test'
import assert from 'node:assert/strict'
import {createSpaceGateway} from '../src/lib/domain/spaceGateway.js'
import {validateSnapshot} from '../src/lib/domain/contracts.js'
import {applySnapshot, createEmptyState} from '../src/lib/domain/reducer.js'

const OBSERVED = Date.UTC(2026, 11, 22, 18, 0, 0)

function liveSnapshot() {
  return {
    epoch: 'epoch-7',
    revision: '41',
    areas: [
      {id: 'a-living', name: 'Living room'},
      {id: 'a-kitchen', name: 'Kitchen'},
      {id: 'a-unknown', name: 'Attic'}
    ],
    devices: [
      {id: 'd-light', instance_id: 'hue', name: 'Living lamp', area_id: 'a-living', available: true},
      {id: 'd-cover', instance_id: 'somfy', name: 'Kitchen blind', area_id: 'a-kitchen', available: true},
      {id: 'd-climate', instance_id: 'daikin', name: 'Living AC', area_id: 'a-living', available: true},
      {id: 'd-sensor', instance_id: 'ble', name: 'Kitchen sensor', area_id: 'a-kitchen', available: true},
      {id: 'd-solar', instance_id: 'shelly', name: 'Solar PV', available: true},
      {id: 'd-unknown', instance_id: 'x', name: 'Mystery', area_id: 'a-unknown', available: true}
    ],
    descriptors: [
      {target: 'light.power', device_id: 'd-light', kind: 'power', unit: 'boolean', access: 'read_write'},
      {target: 'light.brightness', device_id: 'd-light', kind: 'brightness', unit: 'percent', access: 'read_write', min: 0, max: 100},
      {target: 'cover.position', device_id: 'd-cover', kind: 'cover_position', unit: 'percent', access: 'read_write', min: 0, max: 100},
      {target: 'climate.mode', device_id: 'd-climate', kind: 'climate_mode', unit: 'symbol', access: 'read_write', enum_values: ['off', 'heat', 'cool']},
      {target: 'climate.target', device_id: 'd-climate', kind: 'target_temperature', unit: 'tenths_c', access: 'read_write', min: 140, max: 260, step: 5},
      {target: 'climate.temp', device_id: 'd-climate', kind: 'temperature', unit: 'tenths_c', access: 'read'},
      {target: 'sensor.temp', device_id: 'd-sensor', kind: 'temperature', unit: 'tenths_c', access: 'read'},
      {target: 'sensor.hum', device_id: 'd-sensor', kind: 'humidity', unit: 'percent', access: 'read'},
      {target: 'solar.w', device_id: 'd-solar', kind: 'power_draw', unit: 'W', access: 'read'}
    ],
    observations: [
      {target: 'light.power', device_id: 'd-light', value: true, quality: 'confirmed', observed_utc_ms: OBSERVED, revision: '1'},
      {target: 'light.brightness', device_id: 'd-light', value: 72, quality: 'confirmed', observed_utc_ms: OBSERVED, revision: '1'},
      {target: 'cover.position', device_id: 'd-cover', value: 40, quality: 'confirmed', observed_utc_ms: OBSERVED, revision: '1'},
      {target: 'climate.mode', device_id: 'd-climate', value: 'heat', quality: 'confirmed', observed_utc_ms: OBSERVED, revision: '1'},
      {target: 'climate.target', device_id: 'd-climate', value: 215, quality: 'confirmed', observed_utc_ms: OBSERVED, revision: '1'},
      {target: 'climate.temp', device_id: 'd-climate', value: 205, quality: 'confirmed', observed_utc_ms: OBSERVED, revision: '1'},
      {target: 'sensor.temp', device_id: 'd-sensor', value: 214, quality: 'confirmed', observed_utc_ms: OBSERVED, revision: '1'},
      {target: 'sensor.hum', device_id: 'd-sensor', value: 51, quality: 'confirmed', observed_utc_ms: OBSERVED, revision: '1'},
      {target: 'solar.w', device_id: 'd-solar', value: 740, quality: 'confirmed', observed_utc_ms: OBSERVED, revision: '1'}
    ]
  }
}

function jsonResponse(status, body) {
  const headers = {'content-type': 'application/json'}
  if (body.epoch) headers['x-home-event-id'] = 'evt-8'
  return new Response(JSON.stringify(body), {status, headers})
}

function sseResponse(events) {
  const body = events.map(event => [
    event.id ? `id: ${event.id}` : null,
    event.name ? `event: ${event.name}` : null,
    `data: ${JSON.stringify(event.data)}`
  ].filter(Boolean).join('\n')).join('\n\n') + '\n\n'
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode(body))
      controller.close()
    }
  })
  return new Response(stream, {status: 200, headers: {'content-type': 'text/event-stream'}})
}

test('only an authenticated remote session opens a live Space; failures never select fixtures', async () => {
  for (const feature of ['remote_view', 'remote_control']) {
    const live = createSpaceGateway({fetch: async () => sessionResponse(feature)})
    assert.equal(await live.probe(), 'live', feature)
  }

  const signedOut = createSpaceGateway({fetch: async () => jsonResponse(401, {code: 'unauthenticated'})})
  assert.equal(await signedOut.probe(), 'auth')

  const standalone = createSpaceGateway({fetch: async () => new Response('<!doctype html>', {status: 200, headers: {'content-type': 'text/html'}})})
  assert.equal(await standalone.probe(), 'unavailable')

  const offline = createSpaceGateway({fetch: async () => { throw new Error('offline') }})
  assert.equal(await offline.probe(), 'unavailable')
  for (const response of [jsonResponse(503, {}), jsonResponse(200, {features: []}), sessionResponse('local_ui')]) {
    assert.equal(await createSpaceGateway({fetch: async () => response}).probe(), 'unavailable')
  }
})

test('live snapshot maps Ventuno areas, devices, descriptors and observations into Hearth', async () => {
  const calls = []
  const gateway = createSpaceGateway({
    now: () => new Date('2026-12-22T18:01:00Z'),
    fetch: async (url, init) => {
      calls.push({url, init})
      if (url === '/v1/events') return new Response(new ReadableStream(), {headers: {'content-type': 'text/event-stream'}})
      if (url === '/v1/snapshot') return jsonResponse(200, liveSnapshot())
      return jsonResponse(404, {code: 'not_found'})
    }
  })
  const snapshot = await gateway.snapshot(new AbortController().signal)
  validateSnapshot(snapshot)
  assert.equal(gateway.kind, 'live')
  assert.equal(snapshot.cursor.epoch, 'epoch-7')
  assert.equal(snapshot.cursor.seq, 0)
  assert.equal(snapshot.writable, false)
  assert.equal(snapshot.connected, true)
  assert.equal(applySnapshot(createEmptyState(), snapshot).writable, false)
  assert.equal(Object.keys(snapshot.zones).length, 14)
  assert.equal(snapshot.forecast.length, 0)
  assert.equal(snapshot.energy.length, 0)

  assert.equal(snapshot.entities['light.living'].reported.value.brightnessPct, 72)
  assert.equal(snapshot.entities['light.living'].reported.value.on, true)
  assert.equal(snapshot.entities['cover.kitchen'].reported.value.percentOpen, 40)
  assert.equal(snapshot.entities['climate.living'].reported.value.mode, 'heat')
  assert.equal(snapshot.entities['climate.living'].reported.value.targetC, 21.5)
  assert.equal(snapshot.entities['climate.living'].reported.value.measuredC, 20.5)
  assert.equal(snapshot.entities['sensor.kitchen.th'].reported.value.temperatureC, 21.4)
  assert.equal(snapshot.entities['sensor.kitchen.th'].reported.value.humidityPct, 51)
  assert.equal(snapshot.entities['sensor.living.th'].reported.value.temperatureC, 20.5)
  assert.equal(snapshot.entities['solar.array'].reported.value.watts, 740)

  assert.equal(snapshot.bindingsByZone['ground.living'].lightId, 'light.living')
  assert.equal(snapshot.bindingsByZone['ground.living'].climateId, 'climate.living')
  assert.equal(snapshot.bindingsByZone['ground.living'].sensorId, 'sensor.living.th')
  assert.equal(snapshot.bindingsByZone['ground.kitchen'].coverId, 'cover.kitchen')
  assert.equal(snapshot.bindingsByZone['ground.kitchen'].sensorId, 'sensor.kitchen.th')
  assert.equal(snapshot.bindingsByZone['outside.solar'].solarId, 'solar.array')
  assert.equal(Object.values(snapshot.entities).some(entity => entity.zoneId === 'attic'), false)
  assert.match(snapshot.notices['notice.live'].text, /Ventuno/)
  assert.equal(gateway.getSnapshotSync(), snapshot)
  assert.deepEqual(calls.map(call => call.url), ['/v1/events', '/v1/snapshot'])
  assert.equal(gateway.getLiveView().devices.find(d => d.id === 'd-unknown').name, 'Mystery')
  assert.equal(gateway.getLiveView().devices.find(d => d.id === 'd-sensor').signals[0].value, 214)
  gateway.subscribe(snapshot.cursor, () => {}, () => {})()
  assert.equal(calls[0].init.credentials, 'same-origin')
})

test('SSE observation deltas update mapped Hearth entities and resync triggers gap', async () => {
  const fetchMock = async (url) => {
    if (url === '/v1/snapshot') return jsonResponse(200, liveSnapshot())
    if (url === '/v1/events') {
      return sseResponse([
        {
          id: 'evt-9',
          name: 'delta',
          data: {
            type: 'delta',
            event_id: 'evt-9',
            epoch: 'epoch-7',
            revision: '42',
            changes: [{
              type: 'observation',
              target: 'light.brightness',
              device_id: 'd-light',
              value: 35,
              quality: 'confirmed',
              observed_utc_ms: OBSERVED + 1000,
              revision: '2'
            }]
          }
        },
        {
          id: 'evt-10',
          name: 'resync',
          data: {type: 'resync', event_id: 'evt-10', epoch: 'epoch-7', revision: '43'}
        }
      ])
    }
    return jsonResponse(404, {code: 'not_found'})
  }
  const gateway = createSpaceGateway({now: () => new Date('2026-12-22T18:01:00Z'), fetch: fetchMock})
  const snapshot = await gateway.snapshot(new AbortController().signal)
  const deltas = []
  let gap = false
  const stop = gateway.subscribe(snapshot.cursor, delta => deltas.push(delta), () => { gap = true })
  for (let i = 0; i < 50 && !gap; i++) await new Promise(resolve => setTimeout(resolve, 5))
  stop()
  assert.equal(gap, true)
  assert.equal(deltas.length, 1)
  const delta = deltas[0]
  assert.equal(delta.kind, 'entity.reported')
  assert.equal(delta.id, 'light.living')
  assert.equal(delta.seq, 1)
  assert.equal(delta.payload.brightnessPct, 35)
  assert.equal(delta.payload.on, true)
  assert.equal(delta.payload.quality, 'ok')
  assert.equal(delta.revision, 2)
  assert.ok(delta.revision > snapshot.entities['light.living'].revision)
})

test('buffered and duplicate IDs cannot overwrite the baseline; same-revision changes reach unmapped devices', async () => {
  const baseline = liveSnapshot()
  baseline.descriptors.push({target: 'attic.motion', device_id: 'd-unknown', kind: 'motion', unit: 'boolean', access: 'read'})
  const change = value => ({type: 'observation', target: 'attic.motion', device_id: 'd-unknown', value,
    observed_utc_ms: OBSERVED, revision: '2', quality: 'confirmed'})
  const frames = [
    [8, change(false)], [9, change(true)], [9, change(true)],
    [10, {type: 'availability', device_id: 'd-unknown', available: false}],
    [12, change(false)]
  ].map(([n, item]) => {
    const data = {type:'delta', event_id:`evt-${n}`, epoch:baseline.epoch, revision:'42', changes:[item]}
    return `id: ${data.event_id}\r\nevent: delta\r\ndata: ${JSON.stringify(data)}\r\n\r\n`
  }).join('')
  let cancelled = false
  const gateway = createSpaceGateway({fetch: async url => {
    if (url === '/v1/snapshot') return jsonResponse(200, baseline)
    return new Response(new ReadableStream({
      start(controller) {
        for (const part of [frames.slice(0, 10), frames.slice(10)]) controller.enqueue(new TextEncoder().encode(part))
      },
      cancel() { cancelled = true }
    }), {headers:{'content-type':'text/event-stream'}})
  }})
  const snapshot = await gateway.snapshot(new AbortController().signal)
  let gap = false
  const updates = []
  const stop = gateway.subscribe(snapshot.cursor, () => {}, () => { gap = true }, view => updates.push(view))
  await new Promise(resolve => setTimeout(resolve, 0))
  assert.equal(gap, true)
  assert.equal(cancelled, true)
  const view = updates.at(-1)
  const device = view.devices.find(d => d.id === 'd-unknown')
  assert.equal(device.available, false)
  assert.equal(device.signals[0].value, true)
  assert.equal(view.revision, '42')
  assert.equal(view.activity.length, 2)
  assert.equal(view.activity[0].available, false)
  assert.equal(view.activity[1].value, true)
  stop()
})

test('a refused snapshot cancels the already-open stream and preserves auth status', async () => {
  let cancelled = false
  const gateway = createSpaceGateway({fetch: async url => url === '/v1/events'
    ? new Response(new ReadableStream({cancel() { cancelled = true }}), {headers:{'content-type':'text/event-stream'}})
    : new Response(null, {status:403})})
  await assert.rejects(gateway.snapshot(), {status:403})
  assert.equal(cancelled, true)
  assert.equal(gateway.getLiveView(), null)
})

test('heartbeat is only contact, adjacent 64-bit IDs are distinct and older views stay unchanged', async () => {
  const seed = liveSnapshot()
  seed.devices[4].name = 'Grid meter'
  seed.descriptors.push({target:'switch', device_id:'d-cover', kind:'power', unit:'boolean', access:'read'})
  const data = {type:'delta', event_id:'evt-9007199254740993', epoch:seed.epoch, revision:seed.revision,
    changes:[{type:'availability', device_id:'d-cover', available:false}]}
  const stream = `: open\r\n\r\n: keep-alive\r\n\r\nid: ${data.event_id}\r\nevent: delta\r\ndata: ${JSON.stringify(data)}\r\n\r\n`
  const gateway = createSpaceGateway({fetch: async url => {
    if (url === '/v1/events') return new Response(stream, {headers:{'content-type':'text/event-stream'}})
    const response = jsonResponse(200, seed)
    response.headers.set('x-home-event-id', 'evt-9007199254740992')
    return response
  }})
  const snapshot = await gateway.snapshot()
  assert.equal(snapshot.entities['solar.array'], undefined)
  assert.equal(snapshot.entities['light.kitchen'], undefined)
  const initial = gateway.getLiveView()
  const contacts = []
  const reason = await new Promise(resolve => gateway.subscribe(snapshot.cursor, () => {}, resolve, view => contacts.push(view)))
  assert.equal(reason, 'offline')
  assert.equal(contacts.length, 2)
  assert.equal(contacts[0], initial)
  assert.equal(initial.devices[1].available, true)
  assert.equal(initial.devices[1].signals[1].quality, 'missing')
  assert.equal(initial.devices[1].signals[1].value, null)
  assert.equal(initial.activity.length, 0)
  assert.equal(contacts[1].devices[1].available, false)
  assert.equal(contacts[1].activity.length, 1)
})

test('a later foreign target invalidates the entire delta without publishing partial state', async () => {
  const seed = liveSnapshot()
  const event = {type:'delta', event_id:'evt-9', epoch:seed.epoch, revision:'42', changes:[
    {type:'availability', device_id:'d-light', available:false},
    {...seed.observations[0], type:'observation', device_id:'d-cover'}
  ]}
  const gateway = createSpaceGateway({fetch: async url => url === '/v1/events'
    ? sseResponse([{id:event.event_id, name:'delta', data:event}])
    : jsonResponse(200, seed)})
  const snapshot = await gateway.snapshot()
  const initial = gateway.getLiveView()
  const deltas = []
  const views = []
  const reason = await new Promise(resolve => gateway.subscribe(snapshot.cursor,
    delta => deltas.push(delta), resolve, view => views.push(view)))
  assert.equal(reason, 'offline')
  assert.deepEqual(deltas, [])
  assert.deepEqual(views, [])
  assert.equal(gateway.getLiveView(), initial)
})

const csrf = 'synthetic-session-token'
const prompt = {question:'Dim the living lamp\nplease', view:'overview'}
const review = {
  command_id:'4305274d-8a4c-4150-92e9-24881646ed08', target:'light.brightness',
  name:'Living lamp', kind:'brightness', unit:'percent', old_value:72, value:55,
  expected_epoch:'epoch-7', expected_revision:'9007199254740993', expires_utc_ms:OBSERVED + 30_000
}
const proposal = {type:'proposal', proposal:review}
const done = {type:'done'}
const delta = text => ({type:'delta', text})
const encoder = new TextEncoder()
const lines = (...records) => encoder.encode(records.map(record => JSON.stringify(record) + '\n').join(''))
const ndjson = body => new Response(body, {headers:{'content-type':'application/x-ndjson; charset=utf-8'}})
const answer = (...records) => ndjson(lines(...records))
const lampReading = view => view.devices.find(d => d.id === 'd-light').signals.find(s => s.target === review.target)

function sessionResponse(feature, token = csrf) {
  const response = jsonResponse(200, {features:[feature]})
  if (token) response.headers.set('x-csrf-token', token)
  return response
}

async function openJanitor(t, replies, {
  feature = 'remote_control', headers = ['1'], session = () => sessionResponse(feature),
  onContact, customize, now = () => new Date(OBSERVED)
} = {}) {
  const seed = liveSnapshot()
  seed.revision = '9223372036854775806'
  seed.observations.find(o => o.target === review.target).revision = review.expected_revision
  customize?.(seed)
  const calls = []
  let events
  const gateway = createSpaceGateway({now, fetch:async (url, init) => {
    if (url === '/v1/session') return session()
    if (url === '/v1/events') return new Response(new ReadableStream({
      start(controller) { events = controller }
    }), {headers:{'content-type':'text/event-stream'}})
    if (url === '/v1/snapshot') {
      const response = jsonResponse(200, seed)
      const header = headers.shift()
      if (header !== null) response.headers.set('x-home-janitor', header)
      return response
    }
    calls.push({url, ...init, headers:new Headers(init.headers)})
    const reply = replies.shift()
    if (reply instanceof Error) throw reply
    if (typeof reply === 'function') return reply(init)
    return reply
  }})
  assert.equal(await gateway.probe(), 'live')
  const snapshot = await gateway.snapshot()
  const gap = new Promise(resolve => {
    t.after(gateway.subscribe(snapshot.cursor, () => {}, resolve, onContact))
  })
  return {gateway, snapshot, calls, events, gap, signal:new AbortController().signal}
}

test('Janitor availability requires exactly one snapshot opt-in, not a session feature', async t => {
  for (const header of [null, '0', '1, 1']) {
    const {gateway, calls, signal} = await openJanitor(t, [], {feature:'remote_view', headers:[header]})
    assert.notEqual(gateway.getLiveView().janitor, true)
    await assert.rejects(gateway.askJanitor(prompt, () => {}, signal))
    assert.deepEqual(calls, [])
  }
})

test('a later snapshot without opt-in withdraws Janitor even after reconnecting', async t => {
  const {gateway, events, gap, calls, signal} = await openJanitor(t, [answer(delta('Review'), proposal, done)],
    {headers:['1', null]})
  assert.equal(gateway.getLiveView().janitor, true)
  await gateway.askJanitor(prompt, () => {}, signal)
  events.close()
  assert.equal(await gap, 'offline')
  const snapshot = await gateway.snapshot()
  t.after(gateway.subscribe(snapshot.cursor, () => {}, () => {}))
  assert.equal(snapshot.connected, true)
  assert.notEqual(gateway.getLiveView().janitor, true)
  await assert.rejects(gateway.confirmJanitor(review.command_id, signal))
  await assert.rejects(gateway.askJanitor(prompt, () => {}, signal))
  assert.deepEqual(calls.map(c => c.url), ['/v1/janitor'])
})

test('a view-only session refreshes missing CSRF and streams plain text across split UTF-8 before done', async t => {
  let sessions = 0
  let stream
  const bytes = lines(delta('Café <b>on</b>'))
  const split = bytes.indexOf(0xc3) + 1
  const reply = ndjson(new ReadableStream({start(controller) {
    stream = controller
    controller.enqueue(bytes.subarray(0, split))
    controller.enqueue(bytes.subarray(split))
  }}))
  const {gateway, calls, signal} = await openJanitor(t, [reply], {
    session:() => sessionResponse('remote_view', ++sessions === 1 ? null : csrf)
  })
  assert.equal(gateway.getLiveView().janitor, true)
  const chunks = []
  const result = await gateway.askJanitor(prompt, text => {
    chunks.push(text)
    if (chunks.length === 1) {
      stream.enqueue(lines(delta('\nTurn the lamp off'), {type:'done', view:'lights'}))
      stream.close()
    }
  }, signal)
  assert.deepEqual(chunks, ['Café <b>on</b>', '\nTurn the lamp off'])
  assert.equal(result.view, 'lights')
  assert.equal(result.proposal, undefined)
  assert.equal(sessions, 2)
  assert.deepEqual(calls.map(c => c.url), ['/v1/janitor'])
  assert.equal(calls[0].headers.get('x-csrf-token'), csrf)
})

test('a view-only session cannot accept or confirm a writable proposal', async t => {
  const {gateway, calls, signal} = await openJanitor(t, [answer(delta('Review'), proposal, done)],
    {feature:'remote_view'})
  await assert.rejects(gateway.askJanitor(prompt, () => {}, signal))
  await assert.rejects(gateway.confirmJanitor(review.command_id, signal))
  assert.deepEqual(calls.map(c => c.url), ['/v1/janitor'])
})

test('a review preserves the exact target revision and old value; only explicit confirmation dispatches', async t => {
  const {command_id} = review
  const submitted = {command_id, status:'submitted'}
  const confirmed = {command_id, status:'confirmed'}
  const {gateway, snapshot, signal, calls} = await openJanitor(t, [
    answer(delta('Review'), proposal, done), jsonResponse(202, submitted),
    jsonResponse(200, submitted), jsonResponse(200, confirmed)
  ])
  assert.equal(snapshot.writable, false)
  assert.equal(applySnapshot(createEmptyState(), snapshot).writable, false)
  const reading = lampReading(gateway.getLiveView())
  assert.equal(reading.revision, review.expected_revision)
  assert.equal(reading.value, review.old_value)
  const result = await gateway.askJanitor(prompt, () => {}, signal)
  assert.deepEqual(result.proposal, review)
  assert.deepEqual(calls.map(c => c.url), ['/v1/janitor'])
  assert.deepEqual(await gateway.confirmJanitor(command_id, signal), submitted)
  await assert.rejects(gateway.confirmJanitor(command_id, signal))
  assert.deepEqual(await gateway.janitorStatus(command_id, signal), submitted)
  assert.deepEqual(await gateway.janitorStatus(command_id, signal), confirmed)
  assert.deepEqual(calls.map(c => [c.method ?? 'GET', c.url]), [
    ['POST', '/v1/janitor'], ['POST', '/v1/janitor/confirm'],
    ['GET', `/v1/commands/${command_id}`], ['GET', `/v1/commands/${command_id}`]
  ])
  for (const call of calls) {
    assert.equal(call.credentials, 'same-origin')
    assert.equal(call.mode, 'same-origin')
    assert.equal(call.redirect, 'error')
    assert.equal(call.cache, 'no-store')
    if (call.method === 'POST') {
      assert.equal(call.headers.get('x-csrf-token'), csrf)
      assert.match(call.headers.get('content-type'), /^application\/json\b/)
    }
  }
  assert.deepEqual(JSON.parse(calls[0].body), prompt)
  assert.deepEqual(JSON.parse(calls[1].body), {command_id})
  const reported = lampReading(gateway.getLiveView())
  assert.equal(reported.value, review.old_value)
  assert.equal(reported.revision, review.expected_revision)
  assert.equal(gateway.getSnapshotSync().entities['light.living'].reported.value.brightnessPct, review.old_value)
})

test('a newer revision with the same value invalidates review while still connected', async t => {
  let onContact
  const contact = new Promise(resolve => { onContact = resolve })
  const {gateway, events, calls, signal} = await openJanitor(t, [
    answer(delta('Review'), proposal, done), answer(delta('Still connected'), done)
  ], {onContact})
  await gateway.askJanitor(prompt, () => {}, signal)
  const before = lampReading(gateway.getLiveView())
  const update = {type:'delta', event_id:'evt-9', epoch:review.expected_epoch, revision:'9223372036854775807',
    changes:[{type:'observation', target:review.target, device_id:'d-light', value:review.old_value,
      quality:'confirmed', observed_utc_ms:OBSERVED, revision:'9007199254740994'}]}
  events.enqueue(encoder.encode(`id: evt-9\nevent: delta\ndata: ${JSON.stringify(update)}\n\n`))
  const current = lampReading(await contact)
  assert.equal(before.revision, review.expected_revision)
  assert.equal(current.revision, '9007199254740994')
  assert.equal(current.value, review.old_value)
  await assert.rejects(gateway.confirmJanitor(review.command_id, signal))
  await gateway.askJanitor(prompt, () => {}, signal)
  assert.deepEqual(calls.map(c => c.url), ['/v1/janitor', '/v1/janitor'])
})

test('a stale stream before Confirm releases the target, but a lost POST reply stays pending', async t => {
  const {createServer} = await import('vite')
  const server = await createServer({server:{middlewareMode:true,hmr:false},appType:'custom',optimizeDeps:{noDiscovery:true}})
  t.after(() => server.close())
  const {JanitorSession} = await server.ssrLoadModule('/src/lib/janitor/session.svelte.js')
  let time = OBSERVED
  const contact = Promise.withResolvers()
  const offer = (command_id, expires_utc_ms) => answer(delta('Review'), {
    type:'proposal', proposal:{...review, command_id, expires_utc_ms}
  }, done)
  const nextId = '4305274d-8a4c-4150-92e9-24881646ed09'
  const {gateway, snapshot, calls, events, signal} = await openJanitor(t, [
    offer(review.command_id, OBSERVED + 50_000), offer(nextId, OBSERVED + 75_000), new TypeError('lost reply')
  ], {now:() => new Date(time), onContact:contact.resolve})
  const conversation = new JanitorSession({gateway, connectionSignal:signal, liveView:gateway.getLiveView(),
    domain:applySnapshot(createEmptyState(), snapshot)})
  t.after(() => conversation.destroy())

  time += 20_000
  await conversation.send(prompt.question, prompt.view)
  const first = conversation.entries[0]
  assert.equal(first.proposal.command_id, review.command_id)
  time += 25_000 // The proposal is still valid, but the live stream has gone quiet.
  await conversation.confirm(first)
  assert.match(first.outcome, /ask again/i)
  assert.deepEqual(calls.map(c => c.url), ['/v1/janitor'])

  events.enqueue(encoder.encode(': keep-alive\n\n'))
  await contact.promise
  await conversation.send(prompt.question, prompt.view)
  const next = conversation.entries[1]
  await conversation.confirm(next)
  assert.equal(next.outcome, 'Pending')
  assert.deepEqual(calls.map(c => c.url), ['/v1/janitor', '/v1/janitor', '/v1/janitor/confirm'])
  assert.deepEqual(JSON.parse(calls[2].body), {command_id:nextId})
})

test('a gap prevents both confirmation and new questions', async t => {
  const {gateway, events, gap, calls, signal} = await openJanitor(t, [answer(delta('Review'), proposal, done)])
  await gateway.askJanitor(prompt, () => {}, signal)
  events.close()
  assert.equal(await gap, 'offline')
  await assert.rejects(gateway.confirmJanitor(review.command_id, signal))
  await assert.rejects(gateway.askJanitor(prompt, () => {}, signal))
  assert.deepEqual(calls.map(c => c.url), ['/v1/janitor'])
})

test('partial, malformed and failed streams never return actionable reviews', async t => {
  const badUtf8 = lines(delta('X'), proposal, done)
  badUtf8[badUtf8.indexOf(88)] = 0xff
  const failures = [
    answer(delta('Partial'), proposal), answer(proposal, {type:'error', code:'timeout'}),
    answer(proposal, proposal, done), answer(delta('x'), {type:'done', view:'https://example.invalid'}),
    answer({...proposal, proposal:{...review, expected_revision:9007199254740992}}, done),
    answer({...proposal, proposal:{...review, command_id:'../session'}}, done),
    ndjson(badUtf8), ndjson('{"type":"delta","text":"unfinished'), jsonResponse(200, done)
  ]
  const count = failures.length
  const {gateway, calls, signal} = await openJanitor(t, failures)
  for (let i = 0; i < count; i++) await assert.rejects(gateway.askJanitor(prompt, () => {}, signal))
  assert.deepEqual(calls.map(c => c.url), Array(count).fill('/v1/janitor'))
})

test('Janitor limits the answer in UTF-8 bytes and chunks, not JS characters or transport reads', async t => {
  const limit = Array(256).fill(delta('é'.repeat(16)))
  const {gateway, calls, signal} = await openJanitor(t, [
    answer(...limit, done), answer(...limit.slice(1), delta('é'.repeat(17)), done),
    answer(...Array(257).fill(delta('x')), done)
  ])
  let received = ''
  await gateway.askJanitor(prompt, text => { received += text }, signal)
  assert.equal(received, 'é'.repeat(4096))
  await assert.rejects(gateway.askJanitor(prompt, () => {}, signal))
  await assert.rejects(gateway.askJanitor(prompt, () => {}, signal))
  assert.equal(calls.length, 3)
})

test('abort during streaming discards buffered review and does not retry', async t => {
  const controller = new AbortController()
  const {gateway, calls} = await openJanitor(t, [answer(delta('First'), delta('Second'), proposal, done)])
  const seen = []
  await assert.rejects(gateway.askJanitor(prompt, text => {
    seen.push(text)
    controller.abort()
  }, controller.signal))
  assert.deepEqual(seen, ['First'])
  assert.deepEqual(calls.map(c => c.url), ['/v1/janitor'])
  assert.equal(calls[0].signal.aborted, true)
})

test('aborting an in-flight confirmation never retries or reopens the review', async t => {
  const controller = new AbortController()
  const {gateway, calls, signal} = await openJanitor(t, [answer(delta('Review'), proposal, done), init => {
    controller.abort()
    init.signal.throwIfAborted()
    return jsonResponse(202, {command_id:review.command_id, status:'submitted'})
  }])
  await gateway.askJanitor(prompt, () => {}, signal)
  await assert.rejects(gateway.confirmJanitor(review.command_id, controller.signal))
  assert.equal(calls[1].signal.aborted, true)
  await assert.rejects(gateway.confirmJanitor(review.command_id, signal))
  assert.deepEqual(calls.map(c => c.url), ['/v1/janitor', '/v1/janitor/confirm'])
})

for (const status of [401, 403]) {
  test(`a late ${status} on an earlier confirmation ${status === 401 ? 'revokes' : 'preserves'} a newer review`, async t => {
    const posted = Promise.withResolvers()
    const response = Promise.withResolvers()
    const mode = {...review, command_id:'4305274d-8a4c-4150-92e9-24881646ed09', target:'climate.mode',
      name:'Living AC', kind:'climate_mode', unit:'symbol', old_value:'heat', value:'off', expected_revision:'1'}
    const submitted = {command_id:mode.command_id, status:'submitted'}
    const {gateway, signal, calls, gap} = await openJanitor(t, [
      answer(delta('Review'), proposal, done),
      () => { posted.resolve(); return response.promise },
      answer(delta('Review AC'), {type:'proposal', proposal:mode}, done),
      jsonResponse(202, submitted)
    ])
    await gateway.askJanitor(prompt, () => {}, signal)
    const first = assert.rejects(gateway.confirmJanitor(review.command_id, signal), {status})
    await posted.promise
    const next = await gateway.askJanitor({question:'Turn off the AC', view:'climate'}, () => {}, signal)
    assert.deepEqual(next.proposal, mode)
    response.resolve(jsonResponse(status, {code:status === 401 ? 'unauthenticated' : 'denied'}))
    await first
    if (status === 401) {
      assert.equal(await gap, 'auth')
      await assert.rejects(gateway.confirmJanitor(mode.command_id, signal))
      await assert.rejects(gateway.askJanitor(prompt, () => {}, signal))
      assert.equal(calls.length, 3)
    } else {
      assert.deepEqual(await gateway.confirmJanitor(mode.command_id, signal), submitted)
      assert.deepEqual(calls.filter(c => c.url === '/v1/janitor/confirm').map(c => JSON.parse(c.body)),
        [{command_id:review.command_id}, {command_id:mode.command_id}])
    }
  })
}

test('a missing or revoked session cannot silently fall back to another POST', async t => {
  let sessions = 0
  const {gateway, signal, calls} = await openJanitor(t, [], {
    session:() => ++sessions === 1 ? sessionResponse('remote_view', null) : jsonResponse(401, {code:'unauthenticated'})
  })
  await assert.rejects(gateway.askJanitor(prompt, () => {}, signal), {status:401})
  assert.deepEqual(calls, [])
})

test('conflict, denial, lost acknowledgements and unrelated command responses never cause a second dispatch', async t => {
  const other = {command_id:'4305274d-8a4c-4150-92e9-24881646ed09', status:'confirmed'}
  for (const failure of [jsonResponse(409, {code:'conflict'}), jsonResponse(403, {code:'denied'}),
    new TypeError('offline'), jsonResponse(202, other)]) {
    const {gateway, signal, calls} = await openJanitor(t, [answer(delta('Review'), proposal, done), failure])
    await gateway.askJanitor(prompt, () => {}, signal)
    await assert.rejects(gateway.confirmJanitor(review.command_id, signal),
      failure.ok === false ? {status:failure.status} : undefined)
    assert.deepEqual(calls.map(c => c.url), ['/v1/janitor', '/v1/janitor/confirm'])
  }
  const {gateway, signal, calls} = await openJanitor(t, [
    jsonResponse(200, other), jsonResponse(200, {command_id:review.command_id, status:'applied'}),
    jsonResponse(401, {code:'unauthenticated'})
  ])
  await assert.rejects(gateway.janitorStatus(review.command_id, signal))
  await assert.rejects(gateway.janitorStatus(review.command_id, signal))
  await assert.rejects(gateway.janitorStatus(review.command_id, signal), {status:401})
  assert.deepEqual(calls.map(c => c.url), Array(3).fill(`/v1/commands/${review.command_id}`))
})

test('a writable fan descriptor cannot authorize a remote fan mode proposal', async t => {
  const fan = {...review, target:'climate.fan', name:'Living AC', kind:'fan_mode', unit:'symbol',
    old_value:'auto', value:'high', expected_revision:'9007199254740995'}
  const {gateway, signal, calls} = await openJanitor(t, [
    answer(delta('Review fan'), {type:'proposal', proposal:fan}, done)
  ], {customize(seed) {
    seed.descriptors.push({target:fan.target, device_id:'d-climate', kind:'fan_mode', unit:'symbol',
      access:'read_write', enum_values:['auto', 'low', 'medium', 'high']})
    seed.observations.push({target:fan.target, device_id:'d-climate', value:'auto', quality:'confirmed',
      observed_utc_ms:OBSERVED, revision:fan.expected_revision})
  }})
  await assert.rejects(gateway.askJanitor({question:'Raise the fan', view:'climate'}, () => {}, signal))
  await assert.rejects(gateway.confirmJanitor(fan.command_id, signal))
  assert.deepEqual(calls.map(c => c.url), ['/v1/janitor'])
})

test('remote setpoints stay on the half-degree grid even with a finer thermostat descriptor', async t => {
  const target = {...review, target:'climate.target', name:'Living AC', kind:'target_temperature',
    unit:'tenths_c', old_value:215, value:222, expected_revision:'9007199254740997'}
  const valid = {...target, value:220}
  const {gateway, signal} = await openJanitor(t, [
    answer(delta('Review'), {type:'proposal', proposal:target}, done),
    answer(delta('Review'), {type:'proposal', proposal:valid}, done)
  ], {customize(seed) {
    seed.descriptors.find(d => d.target === target.target).step = 1
    seed.observations.find(o => o.target === target.target).revision = target.expected_revision
  }})
  await assert.rejects(gateway.askJanitor({question:'Set 22.2 C', view:'climate'}, () => {}, signal))
  await assert.rejects(gateway.confirmJanitor(target.command_id, signal))
  const result = await gateway.askJanitor({question:'Set 22 C', view:'climate'}, () => {}, signal)
  assert.deepEqual(result.proposal, valid)
})

test('a mired companion identifies a lamp for power review, but a power-only socket is not a light', async t => {
  const lamp = {...review, target:'light.power', kind:'power', unit:'boolean', old_value:false, value:true,
    expected_revision:'9007199254740999'}
  const plug = {...lamp, target:'plug.power', name:'Kitchen socket', expected_revision:'3'}
  const {gateway, snapshot, signal, calls} = await openJanitor(t, [
    answer(delta('Review socket'), {type:'proposal', proposal:plug}, done),
    answer(delta('Review lamp'), {type:'proposal', proposal:lamp}, done)
  ], {customize(seed) {
    Object.assign(seed.descriptors.find(d => d.target === review.target), {
      target:'light.color', kind:'color_temperature', unit:'mired', min:153, max:500
    })
    Object.assign(seed.observations.find(o => o.target === review.target), {target:'light.color', value:300})
    Object.assign(seed.observations.find(o => o.target === lamp.target), {value:false, revision:lamp.expected_revision})
    seed.devices.push({id:'plug', name:'Kitchen socket', area_id:'a-kitchen', available:true})
    seed.descriptors.push({target:'plug.power', device_id:'plug', kind:'power', unit:'boolean', access:'read_write'})
    seed.observations.push({target:'plug.power', device_id:'plug', value:false, quality:'confirmed',
      observed_utc_ms:OBSERVED, revision:'3'})
  }})
  assert.equal(snapshot.entities['light.kitchen'], undefined)
  assert.equal(snapshot.bindingsByZone['ground.kitchen'].lightId, undefined)
  assert.equal(gateway.getLiveView().devices.find(d => d.id === 'plug').signals[0].value, false)
  await assert.rejects(gateway.askJanitor({question:'Turn on the socket', view:'lights'}, () => {}, signal))
  await assert.rejects(gateway.confirmJanitor(plug.command_id, signal))
  const result = await gateway.askJanitor({question:'Turn on the lamp', view:'lights'}, () => {}, signal)
  assert.deepEqual(result.proposal, lamp)
  assert.deepEqual(calls.map(c => c.url), ['/v1/janitor', '/v1/janitor'])
})

test('a never-terminated oversized line is cut off before the next fetch read', async t => {
  let cancelled = false
  let reads = 0
  const oversized = encoder.encode(' '.repeat(16 * 1024 + 1))
  const stream = new ReadableStream({
    pull(controller) {
      if (++reads <= 8) controller.enqueue(oversized)
      else controller.close()
    },
    cancel() { cancelled = true }
  }, {highWaterMark:0})
  const {gateway, signal} = await openJanitor(t, [ndjson(stream)])
  await assert.rejects(gateway.askJanitor(prompt, () => {}, signal))
  assert.equal(reads, 1)
  assert.equal(cancelled, true)
})
