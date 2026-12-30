import {afterAll, beforeAll, jest, test} from 'bun:test'
import assert from 'node:assert/strict'
import {createServer} from 'vite'
import {mapLiveSnapshot} from '../src/lib/domain/spaceGateway.js'

let server, render, App, HomeSession
beforeAll(async () => {
  server = await createServer({server:{middlewareMode:true,hmr:false},appType:'custom',optimizeDeps:{noDiscovery:true}})
  ;({render} = await server.ssrLoadModule('svelte/server'))
  ;({default:App} = await server.ssrLoadModule('/src/App.svelte'))
  ;({HomeSession} = await server.ssrLoadModule('/src/lib/session/home.svelte.js'))
},20_000)
afterAll(async () => { await server?.close() })

const minute = 60_000
const last = Date.parse('2026-10-25T02:59:00Z')
const first = last - 1439 * minute
const now = () => new Date(last+30_000)
const ready = rows => ({status:'ready',rows})
const text = html => html.replace(/<[^>]*>/g,' ').replace(/\s+/g,' ').trim()
const html = (session,initialView = 'overview') => render(App,{props:{session,now,initialView}}).body
const panel = session => html(session,'network').match(/<section [^>]*aria-label="24 h DNS"[\s\S]*?<\/section>/)?.[0] ?? ''

async function open(dns) {
  const seed = mapLiveSnapshot({epoch:'home',revision:'1',areas:[],devices:[],descriptors:[],observations:[]},{now})
  const streams = []
  const session = new HomeSession({now:now(),gateway:{
    kind:'live', snapshot:async () => seed, getLiveView:() => ({revision:'1',devices:[],activity:[],dns}),
    subscribe(cursor,onDelta,onGap,onView) {
      streams.push({onGap,onView})
      return () => {}
    }
  }})
  session.start()
  await Promise.resolve()
  return {session,streams}
}

test('only Network shows signed DNS counts and Paris intervals, independently of the selected room or meter', async () => {
  const {session} = await open(ready([[first,0,0,0],[last-179*minute,11,8,2],[last-119*minute,15,12,3],
    [last-52*minute,40,30,7],[last,34,25,8]]))
  try {
    const chart = panel(session)
    assert.match(text(chart),/DNS · 24 h/)
    assert.match(text(chart),/1 h 15 min/)
    assert.match(text(chart),/Partial · 5 of 1,440 min/)
    assert.doesNotMatch(text(chart),/Served Blocked/)
    assert.match(text(chart),/Number of Queries 100 Served 75 Blocked 20 20%/)
    assert.match(text(chart),/failed and policy-denied/)
    assert.match(chart,/aria-label="02:00 GMT\+2[^"\n]*02:00 GMT\+1[^"\n]*Queries 11, Served 8, Blocked 2/)
    assert.match(chart,/aria-label="02:00 GMT\+1[^"\n]*03:00 GMT\+1[^"\n]*Queries 15, Served 12, Blocked 3/)
    assert.match(chart,/aria-label="03:00 [^"]*Queries 74, Served 55, Blocked 15[^"]*2 of 60 min/)
    assert.match(chart,/aria-label="[^"]*Queries 0, Served 0, Blocked 0/)
    assert.equal((chart.match(/<button [^>]*aria-label="[^"]*Queries /g) ?? []).length,4)
    assert.equal((chart.match(/tabindex="0"/g) ?? []).length,1)
    assert.match(chart,/aria-label="DNS interval"/)
    const page = html(session)
    assert.match(page,/<canvas/)
    for (const view of ['overview','lights','climate'])
      assert.doesNotMatch(html(session,view),/aria-label="24 h DNS"|Number of Queries/)
    const network = html(session,'network')
    assert.doesNotMatch(network,/<canvas|Home scenes|By device|% cached|12 ms|sample data/i)
    assert.ok(page.includes('data-zone="outside.solar"'))
    assert.doesNotMatch(page, /<footer|aria-label="Home scenes"|All off/)
    assert.match(page,/aria-label="Selected zone"/)
    session.inspectZone('outside.garden')
    assert.ok(html(session).includes('aria-label="Selected zone"'))
    session.selectLevel('ground')
    assert.match(text(panel(session)),/Number of Queries 100/)
    assert.ok(html(session).includes('Living room'))
    session.selectLevel('outside')
    assert.match(text(panel(session)),/Number of Queries 100/)
  } finally { session.stop() }
  const demo = new HomeSession({now:now()})
  demo.selectLevel('outside')
  assert.ok(html(demo).includes('Solar generation and outdoor lights'))
  assert.ok(html(demo).includes('aria-label="Home scenes"'))
  assert.doesNotMatch(html(demo),/aria-label="24 h DNS"/)
  assert.match(text(html(demo,'network')),/DNS/)
})

test('disabled, waiting, empty, expired, malformed and measured-zero histories never impersonate each other', async () => {
  const {session,streams} = await open()
  const show = dns => {
    streams[0].onView({...session.liveView,dns},'history')
    return text(panel(session))
  }
  try {
    for (const [dns,explanation] of [[undefined,/not enabled/],[{status:'loading'},/Loading DNS/],
      [ready([]),/Collecting DNS/],[{status:'unavailable'},/DNS history unavailable/],
      [ready([[first-minute,10,9,1]]),/Stale/]]) {
      const content = show(dns)
      assert.match(content,explanation)
      assert.match(content,/Number of Queries — Served — Blocked —/)
    }
    const stale = show(ready([[last-10*minute,5,4,1]]))
    assert.match(stale,/Stale/)
    assert.match(stale,/03:49/)
    assert.match(stale,/Number of Queries 5 Served 4 Blocked 1 20%/)
    const zero = show(ready([[last,0,0,0]]))
    assert.match(zero,/Number of Queries 0 Served 0 Blocked 0/)
    assert.doesNotMatch(zero,/NaN|Infinity|0%|unavailable|Collecting/)
  } finally { session.stop() }
})

test('DNS history cannot keep a silent SSE session alive or survive disconnect, reconnect and stop', async () => {
  jest.useFakeTimers()
  const dns = ready([[last,10,9,1]])
  const {session,streams} = await open(dns)
  try {
    await jest.advanceTimersByTimeAsync(40_000)
    streams[0].onView({...session.liveView,dns:ready([[last,20,19,1]])},'history')
    assert.equal(session.liveView.dns.rows[0][1],20)
    await jest.advanceTimersByTimeAsync(5_000)
    assert.match(text(panel(session)),/DNS history unavailable/)
    assert.doesNotMatch(text(panel(session)),/Number of Queries 20/)
    assert.equal(session.connectionLabel,'Offline')
    assert.ok(!session.liveView?.dns)
    await session.refresh()
    streams[0].onView({...session.liveView,dns:ready([[last,88,87,1]])},'history')
    assert.equal(session.liveView.dns.rows[0][1],10)
    streams[1].onGap('offline')
    assert.ok(!session.liveView?.dns)
    await session.refresh()
    session.stop()
    assert.ok(!session.liveView?.dns)
  } finally {
    session.stop()
    jest.useRealTimers()
  }
})

test('complete UTC minute coverage yields 24 selectable hours even when the Paris clock repeats', async () => {
  const rows = Array.from({length:1440},(_,i) => [first+i*minute,10,7,2])
  const {session} = await open(ready(rows))
  try {
    const chart = panel(session)
    assert.match(text(chart),/Number of Queries 14,400 Served 10,080 Blocked 2,880 20%/)
    assert.doesNotMatch(text(chart),/Partial|Stale/)
    assert.match(text(chart),/1,440 of 1,440 min/)
    assert.equal((chart.match(/<button [^>]*aria-label="[^"]*Queries 600, Served 420, Blocked 120/g) ?? []).length,24)
  } finally { session.stop() }
})

test('a sign-out reported during DNS polling clears the entire private view and rejects late callbacks', async () => {
  const {session,streams} = await open(ready([[last,20,19,1]]))
  try {
    const previous = session.liveView
    streams[0].onGap('auth')
    streams[0].onView(previous,'history')
    await Promise.resolve()
    assert.equal(session.domain.status,'auth')
    assert.equal(session.liveView,null)
    assert.equal(panel(session),'')
    assert.doesNotMatch(html(session,'network'),/Ask Janitor|Janitor conversation|Number of Queries/)
  } finally { session.stop() }
})
