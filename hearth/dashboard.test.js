import {afterAll, beforeAll, test} from 'bun:test'
import assert from 'node:assert/strict'
import {createServer} from 'vite'
import {clockAt} from './src/house.js'
import {createFixtureSnapshot} from './src/lib/domain/fixtures.js'
import {createUiState} from './src/lib/domain/homeState.js'
import {mapLiveSnapshot} from './src/lib/domain/spaceGateway.js'
import {decodeWeather} from './src/lib/domain/weather.js'
import {city, updated, weatherFixture} from './tests/weather.js'

// Share the compiled Svelte modules between the fixture and live views.
let server, render, App
beforeAll(async () => {
  server = await createServer({server:{middlewareMode:true,hmr:false},appType:'custom',optimizeDeps:{noDiscovery:true}})
  ;({render} = await server.ssrLoadModule('svelte/server'))
  ;({default:App} = await server.ssrLoadModule('/src/App.svelte'))
}, 20_000)
afterAll(async () => { await server?.close() })

test('both hands agree with the digital time across noon and midnight',()=>{
  for (const [hhmm,short,long] of [['00:00',0,0],['12:00',0,0],['15:45',112.5,270],['23:59',359.5,354]]) {
    const t=clockAt(new Date('2026-12-22T'+hhmm+':00+01:00'))
    assert.deepEqual([t.time,t.shortHand,t.longHand],[hhmm,short,long])
  }
})

test('dashboard renders the energy, forecast, room and activity controls together',()=>{
  const html=render(App).body
  for(const text of ['6.46','11.91','−5.35','Paris','Import','Solar','Export','Calendar','To do','AI suggestion','Humidity','Lights','Heat','Cool','Living room','12:00','Forecast','Today','Partly cloudy','Movie','All off'])
    assert.ok(html.includes(text),text)
  assert.match(html,/aria-label="Home scenes"/)
  assert.doesNotMatch(html,/<footer|aria-label="24 h DNS"/)
  const card=html.slice(html.indexOf('class="timeRow'),html.indexOf('class="house surface'))
  assert.ok(card.indexOf('<time')>0 && card.indexOf('<time')<card.indexOf('class="dial') && card.indexOf('class="dial')<card.indexOf('class="forecast'))
  assert.equal(card.match(/<button /g)?.length,5)
  assert.equal(card.match(/aria-pressed="true"/g)?.length,1)
  assert.equal(html.match(/class="pin[ "]/g)?.length,6)
})

test('grid marker renders for a configured live meter without becoming a fake zone', async () => {
  const domain = createFixtureSnapshot()
  const ui = createUiState({levelId:'outside', selectedZoneId:'outside.solar'})
  const pins = '/src/lib/house/PinLayer.svelte'
  const html = await renderComponent(pins, {domain, ui, modelWidth:340, hasGrid:true, gridWatts:700})
  assert.match(html, /data-grid="import"/)
  assert.match(html, /aria-label="Grid import · 700 W[^"]*"/)
  assert.match(html, /title="Grid import · 700 W[^"]*"/)
  assert.doesNotMatch(html, /data-zone="grid"/)
  assert.equal((html.match(/data-zone=/g) ?? []).length, 3)
  const demo = await renderComponent(pins, {domain, ui, modelWidth:340})
  assert.doesNotMatch(demo, /data-grid=/)
  assert.equal((demo.match(/class="pin(?:\s|")/g) ?? []).length, 3)
})

async function renderComponent(path, props) {
  const {default: Component} = await server.ssrLoadModule(path)
  return render(Component, {props}).body
}

test('LiveActivity converts Wh readouts to 3-decimal kWh and leaves real power in W', async () => {
  const at = Date.UTC(2026, 11, 29, 12, 0)
  const signal = (kind, value, unit) => ({
    target: 'd1.' + kind, kind, value, unit, quality: 'confirmed', observed_utc_ms: at
  })
  const signalView = {
    revision: '5',
    devices: [{
      id: 'd1', name: 'Shelly Pro EM', area: 'Utility', available: true,
      signals: [
        signal('power_flow', 742, 'W'),
        signal('energy', 1234, 'Wh'),
        signal('energy_returned', 567, 'Wh')
      ]
    }],
    activity: [{
      id: 'evt-1', name: 'Shelly Pro EM', at, ...signal('energy', 1234, 'Wh')
    }]
  }
  const html = await renderComponent('/src/lib/activity/LiveActivity.svelte', {
    view: signalView, connection: 'Live'
  })
  assert.match(html, /742 W/)
  assert.match(html, /1\.234 kWh/)
  assert.match(html, /0\.567 kWh/)
  assert.doesNotMatch(html, /1234 Wh/)
  assert.doesNotMatch(html, /567 Wh/)
})

const visibleText = html => html.replace(/<[^>]*>/g, ' ').replace(/\s+/g,' ').trim()
const sections = ['Overview','Lights','Climate','Network']

test('initialView selects the section and renders one Janitor conversation on every page', () => {
  for (const section of sections) {
    const initialView = section.toLowerCase()
    const html = render(App,{props:{initialView}}).body
    const nav = html.match(/<nav [^>]*aria-label="Home sections"[^>]*>[\s\S]*?<\/nav>/)?.[0] ?? ''
    assert.equal(visibleText(nav),sections.join(' '))
    const active = nav.match(/<(?:a|button) [^>]*(?:aria-current="page"|aria-pressed="true")[^>]*>[\s\S]*?<\/(?:a|button)>/g)
    assert.deepEqual(active?.map(visibleText),[section])
    assert.equal(html.match(/<textarea [^>]*aria-label="Ask Janitor"/g)?.length,1)
    assert.equal(html.match(/<[^>]+(?=[^>]*role="log")(?=[^>]*aria-label="Janitor conversation")[^>]*>/g)?.length,1)
    assert.match(html,/aria-label="Expand conversation"/)
    assert.match(html,/aria-label="Send"/)
    assert.equal(html.includes('<canvas'),section === 'Overview')
    if (section === 'Lights' || section === 'Climate') {
      assert.match(visibleText(html),/Kitchen/)
      assert.match(visibleText(html),/Upstairs/)
      if (section === 'Lights') assert.match(html,/type="range"/)
      else assert.match(visibleText(html),/Heat.*Cool/)
    }
    if (section === 'Network') assert.match(visibleText(html),/DNS/)
  }
})

test('live room views use measured values and do not inherit demo controls or readings', async () => {
  const {HomeSession} = await server.ssrLoadModule('/src/lib/session/home.svelte.js')
  const now = () => new Date(updated)
  const readings = [['brightness','percent',37],['temperature','tenths_c',183],
    ['climate_mode','symbol','heat'],['target_temperature','tenths_c',225]]
  const devices = [{id:'d1',name:'Kitchen',available:true}]
  const descriptors = readings.map(([kind,unit]) => ({target:`d1.${kind}`,device_id:'d1',kind,unit}))
  const observations = descriptors.map(({target,device_id},i) => ({
    target,device_id,value:readings[i][2],quality:'confirmed',observed_utc_ms:updated,revision:'2'
  }))
  const seed = mapLiveSnapshot({epoch:'live',revision:'2',areas:[],devices,descriptors,observations},{now})
  const view = {revision:'2',devices:[{...devices[0],signals:descriptors.map((d,i) => ({...d,...observations[i]}))}],activity:[]}
  const session = new HomeSession({now:now(),gateway:{
    kind:'live',snapshot:async () => seed,getLiveView:() => view,subscribe:() => () => {}
  }})
  session.start()
  try {
    await Promise.resolve()
    for (const section of sections) {
      const html = render(App,{props:{session,now,initialView:section.toLowerCase()}}).body
      const text = visibleText(html)
      assert.doesNotMatch(text,/Garden motion detected|Check the air filters|School pickup|Partly cloudy|740 W|21\.4\s*°|12 ms|% cached|sample data/i)
      assert.match(html,/<textarea (?=[^>]*aria-label="Ask Janitor")(?=[^>]*\bdisabled\b)[^>]*>/)
      assert.doesNotMatch(html,/aria-label="Home scenes"/)
      if (section === 'Lights') {
        assert.match(text,/Kitchen.*37\s*%/)
        assert.doesNotMatch(html,/<input (?![^>]*\bdisabled\b)[^>]*type="range"/)
      }
      if (section === 'Climate') {
        assert.match(text,/Kitchen.*18\.3\s*°/)
        assert.match(text,/22\.5\s*°/)
      }
    }
  } finally { session.stop() }
})

test('live weather follows Paris dates and ages independently of device reports and the 3D view', async () => {
  const {HomeSession} = await server.ssrLoadModule('/src/lib/session/home.svelte.js')
  let time = updated
  const now = () => new Date(time)
  const seed = mapLiveSnapshot({epoch:'live',revision:'2',areas:[],devices:[],descriptors:[],observations:[]}, {now})
  let stream
  const gateway = {
    kind:'live', currentTime:() => time, snapshot:async () => seed, getLiveView:() => null,
    subscribe(cursor,onDelta,onGap,onView,onWeather) {
      stream = {onGap,onWeather}
      return () => {}
    }
  }
  const session = new HomeSession({gateway,now:now()})
  function card() {
    const html = render(App,{props:{session,now}}).body
    return html.slice(html.indexOf('class="timecard'), html.indexOf('class="house surface'))
  }
  session.start()
  try {
    await Promise.resolve()
    assert.doesNotMatch(card(), /Paris|sample|demo/i)
    assert.match(card(), /Forecast unavailable/)
    const update = weather => stream.onWeather(decodeWeather(JSON.stringify(weather),time))
    update({city,updated_utc_ms:null,days:[]})
    assert.match(visibleText(card()), new RegExp(city + ' 23:45'))
    assert.match(card(), /Forecast unavailable/)
    session.turnCamera(30)
    const camera = session.ui.camera, cursor = session.domain.cursor
    const weather = weatherFixture()
    update(weather)
    const html = card()
    assert.equal(html.match(/data-date=/g)?.length,5)
    assert.match(html, /href="https:\/\/open-meteo\.com\/"[^>]*rel="noreferrer"/)
    assert.doesNotMatch(html, /demo|sample|fixture/i)
    for (const text of ['Light rain','Fog','Snow','Thunderstorm','8.4°','-1.7°','13%','11 km/h','Updated 23:45'])
      assert.ok(html.includes(text), text)
    session.selectForecast('2026-03-29')
    assert.doesNotMatch(visibleText(card()),/13%|11 km\/h/)
    session.selectForecast('2026-03-30')
    time += 15*60_000
    session.rollForecast(now())
    assert.equal(session.ui.forecastDate,'2026-03-30')
    assert.doesNotMatch(card(), /data-date="2026-03-28"/)
    assert.match(card(), /2026-04-02 · Forecast unavailable/)
    const next = {...weather,updated_utc_ms:time,days:[...weather.days.slice(1),{...weather.days[0],date:'2026-04-02'}]}
    update(next)
    assert.equal(session.ui.forecastDate,'2026-03-30')
    assert.match(card(), /data-date="2026-03-30"[^>]*aria-pressed="true"/)
    assert.equal(session.ui.camera,camera)
    assert.equal(session.domain.cursor,cursor)
    time += 90*60_000
    assert.doesNotMatch(card(), /stale/i)
    time += 60_000
    assert.match(card(), /stale/i)
    time += 5*3600_000
    assert.ok(card().includes(city))
    assert.doesNotMatch(card(), /data-date=/)
    assert.match(card(), /Forecast unavailable/)
    const previous = stream
    stream.onGap('resync')
    await Promise.resolve()
    previous.onWeather(decodeWeather(JSON.stringify(weather),time))
    assert.ok(!card().includes(city))
    update({...next,updated_utc_ms:time})
    assert.ok(card().includes(city))
    stream.onGap('offline')
    assert.ok(!card().includes(city))
    gateway.snapshot = async () => { throw Object.assign(new Error('denied'),{status:403}) }
    await session.refresh()
    stream.onWeather(decodeWeather(JSON.stringify(next),time))
    assert.equal(session.domain.status,'auth')
    assert.equal(session.weather,null)
  } finally { session.stop() }
})

test('power cards follow signed live power even before the first energy interval', async () => {
  const cards = meter => renderComponent('/src/lib/energy/FlowTotals.svelte', {
    totals:{importWh:1234,solarWh:567,exportWh:89}, meter
  }).then(visibleText)
  assert.equal(await cards({consumptionW:1200,loadW:500,importW:0,solarW:1200,exportW:700}),
    'Consumption 1200 W Import 0 W Solar 1200 W Export 700 W')
  assert.equal(await cards({consumptionW:1000,importW:355,solarW:645,exportW:0}),
    'Consumption 1000 W Import 355 W Solar 645 W Export 0 W')
  assert.equal(await cards({consumptionW:null,importW:null,solarW:0,exportW:null}),
    'Consumption — W Import — W Solar 0 W Export — W')
})

test('a short meter history shows accumulated Wh, not fractional kWh or live power', async () => {
  const now = Date.UTC(2026, 11, 29, 12)
  const meter = {
    consumptionW:990, importW:360, solarW:630, exportW:0,
    samples:[
      {at:now - 120_000, importWh:1000, solarWh:3000, exportWh:20},
      {at:now, importWh:1012, solarWh:3021, exportWh:20}
    ]
  }
  const html = await renderComponent('/src/lib/energy/EnergyPanel.svelte', {
    now, meter, energyView:{intervals:[]}
  })
  const text = visibleText(html)
  assert.match(text, /Partial totals · 2 min measured Import 12 Wh Solar 21 Wh Export 0 Wh/)
  assert.match(text, /40 Wh 20 Wh 0 Wh −20 Wh/)
  assert.match(text, /Consumption 990 W Import 360 W Solar 630 W Export 0 W/)
  assert.doesNotMatch(text, /kWh/)
  assert.match(html, /aria-label="[^"]*Import 12 Wh, Solar 21 Wh, Export 0 Wh"/)
})

test('a clipped energy interval distinguishes a tiny export from zero and a missing channel', async () => {
  const now = Date.UTC(2026, 11, 29, 12)
  const start = now - 86_400_000
  const meter = {samples:[
    {at:start - 99_000, importWh:5, solarWh:null, exportWh:10},
    {at:start + 1_000, importWh:5, solarWh:null, exportWh:11}
  ]}
  const html = await renderComponent('/src/lib/energy/EnergyPanel.svelte', {
    now, meter, energyView:{intervals:[]}
  })
  assert.match(visibleText(html), /Partial totals · 1 s measured Import 0 Wh Solar — Export −0\.01 Wh/)
  assert.match(html, /aria-label="[^"]*Import 0 Wh, Solar —, Export −0\.01 Wh"/)
})

test('the 24 h chart keeps signed energy totals separate from live watts and exposes each measured stack', async () => {
  const now = Date.UTC(2026, 11, 29, 12, 7, 30)
  const meter = {
    consumptionW:1200, importW:0, solarW:1200, exportW:700,
    samples: [
      {at: now - 65 * 60_000, importWh: 0, solarWh: 0, exportWh: 0},
      {at: now - 64 * 60_000, importWh: 100, solarWh: 0, exportWh: 0},
      {at: now - 60_000, importWh: 100, solarWh: 0, exportWh: 0},
      {at: now, importWh: 1234, solarWh: 567, exportWh: 89}
    ]
  }
  const energyView = {intervals: [], totals: {importWh: 0, solarWh: 0, exportWh: 0}}
  const html = await renderComponent('/src/lib/energy/EnergyPanel.svelte', {energyView, meter, now})
  assert.match(html, /Energy · 24 h/)
  const text = visibleText(html)
  assert.match(text, /Partial totals · 2 min measured Import 1\.234 kWh Solar 567 Wh Export −89 Wh/)
  assert.match(text, /1\.8 kWh 0\.9 kWh 0 kWh −0\.9 kWh/)
  assert.doesNotMatch(text, /Live power/i)
  assert.match(text, /Consumption 1200 W Import 0 W Solar 1200 W Export 700 W/)
  assert.match(html, /aria-label="12:07 . 13:07[^"]*Import 1\.134 kWh, Solar 567 Wh, Export −89 Wh"/)
  assert.match(html, /aria-label="11:07 . 12:07[^"]*Import 100 Wh, Solar 0 Wh, Export 0 Wh"/)

  const empty = await renderComponent('/src/lib/energy/EnergyPanel.svelte', {
    energyView, now, meter: {...meter, samples: []}
  })
  assert.match(empty, /collecting/i)
  assert.match(visibleText(empty), /Import — Solar — Export —/)
  assert.doesNotMatch(visibleText(empty), /measured|kWh|\d+\s+Wh\b/)
  assert.match(visibleText(empty), /Consumption 1200 W Import 0 W Solar 1200 W Export 700 W/)
})
