import test from 'node:test'
import assert from 'node:assert/strict'
import {createSpaceGateway} from '../src/lib/domain/spaceGateway.js'
import {applySnapshot, createEmptyState, reduceDelta} from '../src/lib/domain/reducer.js'
import {pinView, solarForZone} from '../src/lib/domain/viewModel.js'
import {weatherFixture} from './weather.js'

const when = Date.UTC(2026, 11, 29, 11)
const grid = 'mains'
const pv = 'roof'

function reading(device_id, kind, value, offset = 0, quality = 'confirmed') {
  return {device_id, target:`${device_id}.${kind}`, value, quality, observed_utc_ms:when + offset, revision:'2'}
}

function snapshot() {
  // Deliberately reverse catalog order. The opt-in selects a channel, not an array index.
  const devices = [pv, grid].map((id, i) => ({
    id, instance_id:'meter', name:`Shelly Pro EM channel ${1-i}`, available:true
  }))
  const descriptors = devices.flatMap(({id}) => ['energy_returned','power_flow','energy'].map(kind => ({
    device_id:id, target:`${id}.${kind}`, kind, unit:kind === 'power_flow' ? 'W' : 'Wh', access:'read'
  })))
  return {epoch:'meter-epoch', revision:'8', areas:[], devices, descriptors, observations:[
    reading(grid,'power_flow',-700), reading(grid,'energy',4560000), reading(grid,'energy_returned',6712000),
    reading(pv,'power_flow',1200), reading(pv,'energy',12345000), reading(pv,'energy_returned',56)
  ]}
}

function openMeter({raw = snapshot(), channel = '0', age = 0, history} = {}) {
  let input, id = 8, time = when + age
  const gateway = createSpaceGateway({now:() => new Date(time), fetch: async (url, init) => {
    if (url.startsWith('/v1/history?')) return history(new URL(url,'https://space.test').searchParams, init)
    if (url === '/v1/events') return new Response(new ReadableStream({start(controller) { input = controller }}),
      {headers:{'content-type':'text/event-stream'}})
    const headers = {'x-home-event-id':`evt-${id}`}
    if (channel !== null) headers['x-home-shelly-grid-channel'] = channel
    if (history) headers['x-home-meter-history'] = raw.epoch
    return Response.json(raw, {headers})
  }})
  function send(offset, ...changes) {
    time = when + offset
    const event_id = `evt-${++id}`
    const data = {type:'delta', epoch:raw.epoch, event_id, revision:String(id),
      changes:changes.map(item => ({type:'observation', ...item}))}
    input.enqueue(new TextEncoder().encode(`id: ${event_id}\nevent: delta\ndata: ${JSON.stringify(data)}\n\n`))
  }
  function heartbeat(offset) {
    time = when + offset
    input.enqueue(new TextEncoder().encode(': keep-alive\n\n'))
  }
  return {gateway,send,heartbeat}
}

async function watch(options) {
  const {gateway,send,heartbeat} = openMeter(options)
  const seed = await gateway.snapshot()
  let domain = applySnapshot(createEmptyState(),seed)
  let next
  const stop = gateway.subscribe(seed.cursor, delta => {
    const result = reduceDelta(domain,delta)
    assert.equal(result.accepted,true)
    domain = result.state
  }, reason => next?.reject(new Error(reason)), view => next?.resolve(view.meter))
  function receive(action, ...args) {
    const promise = new Promise((resolve,reject) => { next = {resolve,reject} })
    action(...args)
    return promise
  }
  return {gateway, stop, domain:() => domain, update:(...args) => receive(send,...args), tick:offset => receive(heartbeat,offset)}
}

test('id-less weather and malformed forecasts neither interrupt nor advance meter replication', async () => {
  const calls = []
  const frame = data => `event: weather\ndata: ${data}\n\n`
  const weather = weatherFixture()
  weather.updated_utc_ms = when
  for (const [i,day] of weather.days.entries()) day.date = new Date(when + i*86400000).toISOString().slice(0,10)
  const {city,days} = weather
  const invalid = [
    {city:'  '}, {city:'A'.repeat(129)}, {city:'A\nB'}, {latitude:0},
    {updated_utc_ms:null}, {updated_utc_ms:when + 600_000}, {days:days.slice(1)},
    ...[{date:days[1].date}, {date:'2026-02-29'}, {code:4}, {code:'61'}, {low_c10:85},
      {high_c10:7000}, {low_c10:0.1}, {precipitation_pct:101}, {wind_kmh:-1}, {wind_kmh:undefined},
      {url:'invalid'}].map(change => ({days:[{...days[0],...change},...days.slice(1)]}))
  ]
  function delta(id, watts) {
    const event_id = `evt-${id}`
    const body = {event_id, type:'delta', epoch:'meter-epoch', revision:String(id),
      changes:[{type:'observation', ...reading(pv,'power_flow',watts,id)}]}
    return `id: ${event_id}\nevent: delta\ndata: ${JSON.stringify(body)}\n\n`
  }
  const stream = frame(JSON.stringify({city, updated_utc_ms:null, days:[]})) + delta(9,1300) +
    frame(JSON.stringify(weather)) + frame('{') + frame(' '.repeat(4096) + JSON.stringify(weather)) +
    invalid.map(change => frame(JSON.stringify({...weather,...change}))).join('') +
    'id: evt-10\n' + frame(JSON.stringify(weather)) + delta(10,1400)
  const bytes = new TextEncoder().encode(stream)
  const split = bytes.indexOf(0xc3)+1
  const gateway = createSpaceGateway({now:() => new Date(when+100), fetch: async (url, init) => {
    calls.push([url,new Headers(init.headers).get('X-Home-Weather')])
    if (url === '/v1/events') return new Response(new ReadableStream({
      start(controller) {
        controller.enqueue(bytes.subarray(0,split))
        controller.enqueue(bytes.subarray(split))
        controller.close()
      }
    }), {headers:{'content-type':'text/event-stream'}})
    return Response.json(snapshot(), {headers:{'x-home-event-id':'evt-8','x-home-shelly-grid-channel':'0'}})
  }})
  const seed = await gateway.snapshot()
  const updates = [], deltas = [], power = []
  await new Promise(resolve => gateway.subscribe(seed.cursor, delta => deltas.push(delta.seq), resolve,
    view => power.push(view.meter.solarW), value => updates.push(value)))
  assert.deepEqual(power,[1300,1400])
  assert.deepEqual(deltas,[1,2])
  assert.deepEqual(calls,[['/v1/events','1'],['/v1/snapshot',null]])
  assert.deepEqual(updates.map(value => [value.city,value.days.length]), [[city,0],[city,5]])
  assert.equal(updates[1].days[0].highC,8.4)
  assert.equal(updates[1].days[0].lowC,-1.7)
  assert.equal(updates[1].days[1].windKmh,null)
})

test('approved grid channel 0: a 700 W export from 1200 W of solar leaves 500 W at home and lights up the roof pin', async () => {
  const {gateway,domain,stop} = await watch()
  try {
    const state = domain()
    assert.equal(solarForZone(state).watts,1200)
    assert.equal(pinView(state,{tool:'inspect'},'outside.solar').reading,'1200 W')
    const meter = gateway.getLiveView().meter
    assert.equal(meter.loadW,500)
    assert.equal(meter.consumptionW,1200, 'the card adds solar and import before subtracting export')
    assert.equal(meter.importW,0)
    assert.equal(meter.exportW,700)
    assert.equal(meter.importWh,4560000)
    assert.equal(meter.exportWh,6712000)
    assert.equal(meter.solarWh,12345000)
    assert.deepEqual(meter.samples,[{at:when,importWh:4560000,solarWh:12345000,exportWh:6712000}])
    assert.equal(state.writable,false)
    assert.equal(state.energy.length,0, 'lifetime meter counters are not hourly energy')
  } finally { stop() }
})

test('Consumption adds same-poll solar and import, including a measured zero', async () => {
  const {update,stop} = await watch()
  try {
    const power = (t,net,solar) => update(t,reading(grid,'power_flow',net,t),reading(pv,'power_flow',solar,t))
    assert.equal((await power(5000,355,645)).consumptionW,1000)
    assert.equal((await power(10000,0,0)).consumptionW,0)
    assert.equal((await power(15000,-700,1200)).consumptionW,1200)
  } finally { stop() }
})

test('separate SSE changes join only the same meter poll; reset counters never become consumption spikes', async () => {
  const {gateway,domain,update,stop} = await watch()
  try {
    const baseline = gateway.getLiveView().meter
    const gridOnly = await update(5000, reading(grid,'power_flow',242,5000))
    assert.equal(gridOnly.loadW,null)
    assert.equal(gridOnly.consumptionW,null)
    assert.equal(gridOnly.importW,242)
    assert.equal(gridOnly.samples.length,1)
    const pair = await update(5000, reading(pv,'power_flow',0,5000))
    assert.equal(pair.loadW,242)
    assert.equal(pair.exportW,0)
    assert.equal(solarForZone(domain()).watts,0)
    assert.equal(pair.samples,baseline.samples,'power alone is not measured energy')
    const partial = await update(5000, reading(grid,'energy',0,5000), reading(pv,'energy',1,5000))
    assert.equal(partial.samples,baseline.samples,'do not mix partial counter updates')
    const reset = await update(5000,reading(grid,'energy_returned',3,5000))
    assert.deepEqual(reset.samples.at(-1),{at:when+5000,importWh:0,solarWh:1,exportWh:3})
    assert.equal(reset.importWh,0)
    assert.equal(reset.solarWh,1)
    assert.equal(reset.samples.length,2)
    assert.equal(baseline.samples.length,1)
    assert.equal(baseline.importWh,4560000)
    const down = await update(6000,{type:'availability',device_id:pv,available:false})
    assert.equal(down.solarW,null)
    assert.equal(down.solarWh,null)
    assert.equal(down.loadW,null)
    assert.equal(down.consumptionW,null)
    assert.equal(down.importW,242)
    assert.equal(solarForZone(domain()).watts,null)
    const restored = await update(7000,{type:'availability',device_id:pv,available:true},reading(grid,'power_flow',-900,7000),reading(pv,'power_flow',300,7000))
    assert.equal(restored.exportW,900)
    assert.equal(restored.loadW,null, 'inconsistent power readings cannot imply negative house load')
  } finally { stop() }
})

test('fresh counter or transport heartbeat cannot keep stale watts on the dashboard', async () => {
  const {domain,update,tick,stop} = await watch()
  try {
    const idle = await tick(61000)
    assert.equal(idle.loadW,null)
    assert.equal(idle.consumptionW,null)
    assert.equal(idle.solarW,null)
    assert.equal(solarForZone(domain()).watts,null)
    assert.equal(idle.solarWh,12345000)
    const partial = await update(62000,reading(pv,'energy',12345123,62000),reading(grid,'power_flow',321,62000),reading(pv,'power_flow',456,62000,'stale'))
    assert.equal(partial.loadW,null)
    assert.equal(partial.importW,321)
    assert.equal(partial.solarW,null)
    assert.equal(solarForZone(domain()).watts,null)
    const expired = await tick(363000)
    assert.equal(expired.importWh,null)
    assert.equal(expired.solarWh,null)
    assert.equal(expired.exportWh,null)
  } finally { stop() }
})

test('no default wiring, cross-instance pairing, ambiguous owner, bad units or unrelated power meter', async () => {
  for (const change of [
    raw => { raw.devices[0].instance_id = 'other' },
    raw => { raw.devices[0].name = 'Another channel 1' },
    raw => { raw.devices.push({...raw.devices[0],id:'ambiguous'}) },
    raw => { raw.descriptors.find(d => d.kind === 'power_flow').unit = 'mW' }
  ]) {
    const raw = snapshot()
    change(raw)
    const {gateway,domain,stop} = await watch({raw})
    try {
      assert.equal(gateway.getLiveView().meter,null)
      assert.equal(solarForZone(domain()).watts,null)
    } finally { stop() }
  }
  for (const channel of [null,'2','0, 1']) {
    const {gateway,domain,stop} = await watch({channel})
    try {
      assert.equal(gateway.getLiveView().meter,null)
      assert.equal(solarForZone(domain()).watts,null)
    } finally { stop() }
  }
})

test('power-only readings cannot invent energy even after many polls', async () => {
  const raw = snapshot()
  raw.observations = [reading(pv,'power_flow',101),reading(grid,'power_flow',220)]
  const {gateway,domain,update,stop} = await watch({channel:'1',raw})
  try {
    const initial = gateway.getLiveView().meter
    assert.equal(initial.importW,101)
    assert.equal(initial.loadW,321)
    assert.equal(initial.solarWh,null)
    assert.equal(solarForZone(domain()).watts,220)
    for (let i=1;i<=64;i++) await update(i*5000,reading(grid,'power_flow',100+i,i*5000),reading(pv,'power_flow',-30,i*5000))
    const latest = gateway.getLiveView().meter
    assert.equal(latest.samples.length,0)
    assert.equal(latest.loadW,134)
    await gateway.snapshot()
    assert.equal(gateway.getLiveView().meter.samples.length,0,'a new old snapshot cannot inherit prior readings')
    assert.equal(gateway.getLiveView().meter.loadW,null)
  } finally { stop() }
})

test('a fresh browser reads only the synchronized metering history and rolls forward beyond 60 polls', async () => {
  const registers = {'mains.energy':4560000,'mains.energy_returned':6712000,'roof.energy':12345000}
  const first = when - 86400000
  const history = (query, init) => {
    assert.equal(init.headers['X-Home-Meter-History'],'meter-epoch')
    const capability = query.get('capability')
    const value = registers[capability]
    assert.ok(value)
    assert.equal(query.get('resolution'),'raw')
    assert.ok(Number(query.get('start_utc_ms')) <= first)
    const rows = Array.from({length:1440}, (_, i) =>
      ({ts_utc_ms:first+i*60000, quality:'confirmed', value:value-1440+i}))
    return Response.json({capability,resolution:'raw',cursor:null,rows})
  }
  const {gateway,update,stop} = await watch({history})
  try {
    const initial = gateway.getLiveView().meter.samples
    assert.equal(initial[0].at,first)
    assert.equal(initial[0].solarWh,12345000-1440)
    assert.equal(initial.at(-1).at,when)
    for (let i=1;i<=180;i++) {
      const t = i*5000
      await update(t,reading(grid,'energy',4560000+i,t),reading(grid,'energy_returned',6712000+i,t),reading(pv,'energy',12345000+i,t))
    }
    const series = gateway.getLiveView().meter.samples
    assert.ok(series.length <= 1443)
    assert.ok(series[0].at >= first+14*60000 && series[0].at <= first+15*60000)
    assert.equal(series.at(-1).solarWh,12345180)
    assert.equal(initial.at(-1).solarWh,12345000)
  } finally { stop() }
})

test('a denied history request cannot leave the view signed in; cross-target rows cannot seed the chart', async () => {
  const denied = openMeter({history:() => new Response(null,{status:401})})
  await assert.rejects(denied.gateway.snapshot(), error => error.status === 401)
  assert.equal(denied.gateway.getLiveView(),null)
  const bad = openMeter({history:() => Response.json({
    capability:'foreign', resolution:'raw', cursor:null, rows:[{ts_utc_ms:when-60000,quality:'confirmed',value:1}]
  })})
  await assert.rejects(bad.gateway.snapshot(),/history/i)
  assert.equal(bad.gateway.getLiveView(),null)
})

test('one history page crossing minute rollover drops just the expired boundary, never the live view', async () => {
  const history = query => {
    const capability = query.get('capability')
    const rows = [0,1,2].map(n => ({ts_utc_ms:when-86400000+n*60000, quality:'confirmed', value:50+n}))
    if (capability === 'roof.energy') rows.shift()
    return Response.json({capability,resolution:'raw',cursor:null,rows})
  }
  const {gateway,stop} = await watch({history})
  try {
    const {samples,loadW} = gateway.getLiveView().meter
    assert.equal(loadW,500)
    assert.deepEqual(samples.map(s=>s.at),[when-86340000,when-86280000,when])
    assert.equal(samples[0].solarWh,51)
    assert.equal(samples[0].importWh,51)
  } finally { stop() }
})
