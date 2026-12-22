import test from 'node:test'
import assert from 'node:assert/strict'
import {createServer} from 'vite'
import {clockAt} from './src/house.js'

test('both hands agree with the digital time across noon and midnight',()=>{
  for (const [hhmm,short,long] of [['00:00',0,0],['12:00',0,0],['15:45',112.5,270],['23:59',359.5,354]]) {
    const t=clockAt(new Date('2026-12-22T'+hhmm+':00+01:00'))
    assert.deepEqual([t.time,t.shortHand,t.longHand],[hhmm,short,long])
  }
})

test('dashboard renders the energy, forecast, room and activity controls together',async()=>{
  const server=await createServer({server:{middlewareMode:true,hmr:false},appType:'custom',optimizeDeps:{noDiscovery:true}})
  try {
    const {render}=await server.ssrLoadModule('svelte/server')
    const {default:App}=await server.ssrLoadModule('/src/App.svelte')
    const html=render(App).body
    for(const text of ['6.46','11.91','−5.35','Paris','Import','Solar','Export','Calendar','To do','AI suggestion','Humidity','Lights','Heat','Cool','Living room','12:00','Forecast','Today','Partly cloudy','Movie','All off'])
      assert.ok(html.includes(text),text)
    const card=html.slice(html.indexOf('class="timeRow'),html.indexOf('class="house surface'))
    assert.ok(card.indexOf('<time')>0 && card.indexOf('<time')<card.indexOf('class="dial') && card.indexOf('class="dial')<card.indexOf('class="forecast'))
    assert.equal(card.match(/<button /g)?.length,5)
    assert.equal(card.match(/aria-pressed="true"/g)?.length,1)
    assert.equal(html.match(/class="pin[ "]/g)?.length,6)
  } finally {await server.close()}
})
