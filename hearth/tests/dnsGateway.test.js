import {afterEach, beforeEach, jest, test} from 'bun:test'
import assert from 'node:assert/strict'
import {createSpaceGateway} from '../src/lib/domain/spaceGateway.js'
import {updated, weatherFixture} from './weather.js'

const minute = 60_000
const now = updated + 23_456
const first = updated - 1439 * minute
const page = rows => ({capability:'dns.queries', resolution:'1m', cursor:null, rows})
const json = rows => Response.json(page(rows))
const settle = () => jest.advanceTimersByTimeAsync(0)

beforeEach(() => jest.useFakeTimers())
afterEach(() => jest.useRealTimers())

function relay(reply, scope = 'home') {
  const calls = []
  let input, time = now
  const devices = ['grid','pv'].map((id,i) => ({id, name:`Shelly Pro EM channel ${i}`, instance_id:'meter', available:true}))
  const descriptors = devices.map(({id}) => ({device_id:id, target:id, kind:'power_flow', unit:'W'}))
  const observations = descriptors.map(({target,device_id},i) => ({target,device_id, value:i ? 320 : 100,
    observed_utc_ms:updated, revision:'1', quality:'confirmed'}))
  const snapshot = {epoch:'home',revision:'1',areas:[],devices,descriptors,observations}
  const gateway = createSpaceGateway({now:() => new Date(time), fetch:async (url, init) => {
    if (url === '/v1/events') return new Response(new ReadableStream({start(controller) { input = controller }}),
      {headers:{'content-type':'text/event-stream'}})
    if (url === '/v1/snapshot') {
      const headers = {'x-home-event-id':'evt-1', 'x-home-shelly-grid-channel':'0'}
      if (scope !== null) headers['x-home-dns-history'] = scope
      return Response.json(snapshot,{headers})
    }
    calls.push({url,init})
    return reply(calls.length)
  }})
  return {gateway, calls, emit:frame => input.enqueue(new TextEncoder().encode(frame + '\n\n')),
    advance:ms => { time += ms; return jest.advanceTimersByTimeAsync(ms) }}
}

test('an opted-in snapshot starts one scoped DNS read without delaying the meter, weather or stream', async () => {
  const pending = Promise.withResolvers()
  const {gateway,calls,emit,advance} = relay(n => n === 1 ? pending.promise : json([[updated+minute,0,0,0]]))
  const seed = await gateway.snapshot()
  const views = [], forecasts = []
  const stop = gateway.subscribe(seed.cursor, undefined, undefined, view => views.push(view), weather => forecasts.push(weather))
  try {
    assert.equal(calls.length,1)
    const {url,init} = calls[0]
    assert.equal(url, `/v1/history?capability=dns.queries&start_utc_ms=${first}&end_utc_ms=${now}&resolution=1m`)
    assert.equal(init.headers['X-Home-DNS-History'],'home')
    assert.equal(init.headers['X-Home-Meter-History'],undefined)
    assert.equal(init.credentials,'same-origin')
    assert.equal(init.mode,'same-origin')
    assert.equal(init.redirect,'error')
    assert.equal(init.cache,'no-store')
    assert.equal(gateway.getLiveView().meter.gridW,100)
    emit(`event: weather\ndata: ${JSON.stringify(weatherFixture())}`)
    const change = {type:'observation',target:'grid',device_id:'grid',value:155,revision:'2',quality:'confirmed',observed_utc_ms:now}
    emit('id: evt-2\nevent: delta\ndata: ' + JSON.stringify({event_id:'evt-2',type:'delta',epoch:'home',revision:'2',changes:[change]}))
    await settle()
    assert.equal(forecasts[0].days.length,5)
    assert.equal(views.at(-1).meter.gridW,155)
    const rows = [[first,10,7,2],[updated,0,0,0]]
    pending.resolve(json(rows))
    await settle()
    const seeded = views.at(-1)
    assert.deepEqual(seeded.dns.rows,rows)
    assert.equal(seeded.revision,'2')
    assert.equal(seeded.meter.gridW,155)
    emit('id: evt-3\nevent: delta\ndata: ' + JSON.stringify({event_id:'evt-3',type:'delta',epoch:'home',revision:'3',
      changes:[{type:'availability',device_id:'grid',available:false}]}))
    await settle()
    assert.equal(views.at(-1).dns,seeded.dns)
    assert.equal(views.at(-1).meter.gridW,null)
    await advance(minute-1)
    assert.equal(calls.length,1)
    await advance(1)
    assert.equal(calls.length,2)
    assert.match(calls[1].url,new RegExp(`start_utc_ms=${first+minute}&end_utc_ms=${now+minute}`))
    assert.deepEqual(views.at(-1).dns.rows,[[updated+minute,0,0,0]])
    assert.deepEqual(seeded.dns.rows,rows)
  } finally { stop() }
  await advance(minute)
  assert.equal(calls.length,2)
  assert.ok(!gateway.getLiveView()?.dns)
})

test('old servers and foreign snapshot grants never cause speculative DNS reads', async () => {
  for (const scope of [null,'different-home']) {
    const {gateway,calls,advance} = relay(() => json([]),scope)
    const seed = await gateway.snapshot()
    const stop = gateway.subscribe(seed.cursor)
    try {
      await advance(minute)
      assert.deepEqual(calls,[])
      assert.equal(gateway.getLiveView().dns?.status ?? 'disabled',scope === null ? 'disabled' : 'unavailable')
    } finally { stop() }
  }
})

test('reject the entire optional page on malformed, oversized, overlapping or out-of-scope data; recover next poll', async () => {
  const normal = page([[updated,3,2,1]])
  const invalid = [
    {...normal,capability:'foreign'}, {...normal,resolution:'raw'}, {...normal,cursor:'more'}, {...normal,extra:1},
    page([[first,1,1,0],[first,1,1,0]]), page([[updated,0,0,0],[first,0,0,0]]), page([[first-minute,1,1,0]]),
    page([[updated+minute,1,0,0]]), page([[updated+1,1,0,0]]), page([[first,5,4,0],[updated,5,4,2]]),
    page([[updated,3,0,-1]]), page([[updated,3,0.5,0]]), page([[updated,3,0]]), page([[updated,'3',2,1]]),
    page([[updated,Number.MAX_SAFE_INTEGER+1,2,1]]), page([[first,1,1,0],[updated,Number.MAX_SAFE_INTEGER,2,1]]),
    page(Array.from({length:1442},(_,i) => [first+i*minute,1,1,0])),
    new Response(' '.repeat(256*1024)+JSON.stringify(normal), {headers:{'content-type':'application/json'}}),
    new Response('{"rows":[],'+JSON.stringify(normal).slice(1),{headers:{'content-type':'application/json'}}),
    new Response(null,{status:503})
  ]
  const {gateway,advance} = relay(n => {
    const result = invalid[n-2]
    return result instanceof Response ? result : Response.json(result ?? normal)
  })
  const seed = await gateway.snapshot()
  const stop = gateway.subscribe(seed.cursor)
  try {
    await settle()
    assert.deepEqual(gateway.getLiveView().dns?.rows,normal.rows)
    for (let i=0; i<invalid.length; i++) {
      await jest.advanceTimersByTimeAsync(minute)
      const view = gateway.getLiveView()
      assert.equal(view.dns.status,'unavailable',`rejection ${i}`)
      assert.equal(view.dns.rows,undefined)
      assert.equal(view.meter.gridW,100)
    }
    await advance(minute)
    assert.deepEqual(gateway.getLiveView().dns.rows,normal.rows)
  } finally { stop() }
})

test('DNS timeout, subscription loss and a replacement snapshot retire old work, including late resolutions', async () => {
  const deferred = [Promise.withResolvers(),Promise.withResolvers()]
  const {gateway,calls,emit,advance} = relay(n => deferred[n-1]?.promise ?? json([]))
  const old = await gateway.snapshot()
  let gap
  const oldViews = []
  const stop = gateway.subscribe(old.cursor,undefined,reason => gap = reason,view => oldViews.push(view))
  try {
    await advance(30_000)
    assert.equal(calls[0]?.init.signal.aborted,true)
    assert.equal(gateway.getLiveView().dns.status,'unavailable')
    await advance(30_000)
    assert.equal(calls.length,2)
    emit('id: evt-4\nevent: delta\ndata: {"event_id":"evt-4","type":"delta","epoch":"home","revision":"4"}')
    await settle()
    assert.equal(gap,'offline')
    assert.equal(calls[1].init.signal.aborted,true)
    assert.ok(!gateway.getLiveView()?.dns)
    const replacement = await gateway.snapshot()
    const close = gateway.subscribe(replacement.cursor)
    try {
      const oldCount = oldViews.length
      for (const request of deferred) request.resolve(json([[updated,99,99,0]]))
      await settle()
      assert.equal(oldViews.length,oldCount)
      assert.deepEqual(gateway.getLiveView().dns.rows,[])
    } finally { close() }
    await advance(minute*2)
    assert.equal(calls.length,3)
  } finally { stop() }
})

test('a signed-out DNS read revokes the live subscription rather than retaining authenticated history', async () => {
  const {gateway,advance,calls} = relay(n => n === 1 ? json([[updated,5,4,1]]) : new Response(null,{status:401}))
  let gap
  const seed = await gateway.snapshot()
  const stop = gateway.subscribe(seed.cursor,undefined,reason => gap = reason)
  try {
    await settle()
    assert.deepEqual(gateway.getLiveView().dns?.rows,[[updated,5,4,1]])
    await advance(minute)
    assert.equal(gap,'auth')
    assert.equal(gateway.getLiveView(),null)
    await advance(minute)
    assert.equal(calls.length,2)
  } finally { stop() }
})

test('superseding a snapshot cancels a stalled DNS body and retires its poll interval', async () => {
  let cancelled = false
  const {gateway,calls,advance} = relay(n => n === 1
    ? new Response(new ReadableStream({cancel() { cancelled = true }}),{headers:{'content-type':'application/json'}})
    : json([[updated,8,7,1]]))
  const seed = await gateway.snapshot()
  const stop = gateway.subscribe(seed.cursor)
  try {
    await settle()
    const replacement = await gateway.snapshot()
    const close = gateway.subscribe(replacement.cursor)
    try {
      await settle()
      assert.equal(cancelled,true)
      assert.equal(calls[0].init.signal.aborted,true)
      await advance(minute)
      assert.equal(calls.length,3)
      assert.deepEqual(gateway.getLiveView().dns.rows,[[updated,8,7,1]])
    } finally { close() }
  } finally { stop() }
})

test('a revoked series grant disables polls until a new snapshot without dropping the signed-in meter',async () => {
  const {gateway,calls,advance} = relay(n => n === 1 ? new Response(null,{status:403}) : json([]))
  const first = await gateway.snapshot()
  const stop = gateway.subscribe(first.cursor)
  try {
    await settle()
    assert.equal(gateway.getLiveView().dns.status,'unavailable')
    assert.equal(gateway.getLiveView().meter.gridW,100)
    await advance(minute)
    assert.equal(calls.length,1)
    const second = await gateway.snapshot()
    const close = gateway.subscribe(second.cursor)
    try {
      await settle()
      assert.deepEqual(gateway.getLiveView().dns.rows,[])
    } finally { close() }
  } finally { stop() }
})
