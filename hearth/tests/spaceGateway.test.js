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
  return new Response(JSON.stringify(body), {status, headers: {'content-type': 'application/json'}})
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

test('probe distinguishes live Space, signed-out Space, and standalone fixture mode', async () => {
  const live = createSpaceGateway({fetch: async () => jsonResponse(200, {features: ['remote_view']})})
  assert.equal(await live.probe(), 'live')

  const signedOut = createSpaceGateway({fetch: async () => jsonResponse(401, {code: 'unauthenticated'})})
  assert.equal(await signedOut.probe(), 'auth')

  const standalone = createSpaceGateway({fetch: async () => new Response('<!doctype html>', {status: 200, headers: {'content-type': 'text/html'}})})
  assert.equal(await standalone.probe(), 'fixture')

  const offline = createSpaceGateway({fetch: async () => { throw new Error('offline') }})
  assert.equal(await offline.probe(), 'fixture')
})

test('live snapshot maps Ventuno areas, devices, descriptors and observations into Hearth', async () => {
  const calls = []
  const gateway = createSpaceGateway({
    now: () => new Date('2026-12-22T18:01:00Z'),
    fetch: async (url, init) => {
      calls.push({url, init})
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
  assert.equal(calls[0].url, '/v1/snapshot')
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
