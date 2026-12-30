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

test('only an authenticated remote view opens a live Space; failures never select fixtures', async () => {
  const live = createSpaceGateway({fetch: async () => jsonResponse(200, {features: ['remote_view']})})
  assert.equal(await live.probe(), 'live')

  const signedOut = createSpaceGateway({fetch: async () => jsonResponse(401, {code: 'unauthenticated'})})
  assert.equal(await signedOut.probe(), 'auth')

  const standalone = createSpaceGateway({fetch: async () => new Response('<!doctype html>', {status: 200, headers: {'content-type': 'text/html'}})})
  assert.equal(await standalone.probe(), 'unavailable')

  const offline = createSpaceGateway({fetch: async () => { throw new Error('offline') }})
  assert.equal(await offline.probe(), 'unavailable')
  for (const response of [jsonResponse(503, {}), jsonResponse(200, {features: []})]) {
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
