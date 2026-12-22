import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {render} from '../src/house.js'
import {buildRendererHome, layoutZonePins} from '../src/lib/domain/viewModel.js'
import {createUiState} from '../src/lib/domain/homeState.js'
import {createFixtureSnapshot} from '../src/lib/domain/fixtures.js'
import {pickZone, isTap} from '../src/lib/domain/cameraGate.js'
import {ZONES_BY_LEVEL} from '../src/lib/domain/ids.js'

test('picks use the visible depth winner, transformed canvas rect and active floor only', () => {
  const home = buildRendererHome(createFixtureSnapshot(),createUiState())
  const width = 246, height = 200
  const picks = new Uint16Array(width*height).fill(65535)
  const image = render(width,height,home,-32,false,picks)
  const rect = {left:-40,top:-20,width:369,height:300}
  for (const id of [1,2,3]) {
    const p = picks.indexOf(id)
    assert.ok(p >= 0)
    assert.equal(image[p*4+3],255)
    const point = {clientX:rect.left+(p%width+0.5)*1.5,clientY:rect.top+(Math.floor(p/width)+0.5)*1.5}
    assert.equal(pickZone(picks,width,height,rect,point,'ground'), ZONES_BY_LEVEL.ground[id-1])
    assert.equal(pickZone(picks,width,height,rect,point,'outside'),null)
  }
  assert.equal(picks[0],0)
  assert.equal(pickZone(picks,width,height,rect,{clientX:-50,clientY:0},'ground'),null)
  const original = picks.slice()
  render(width,height,home,55,false,picks)
  assert.ok(original.some((id,i) => id !== 0 && picks[i] !== id))
})

test('a drag cannot become a tap by returning to the starting point or changing pointer', () => {
  const start = {pointerId:3,x:10,y:15,moved:false}
  const end = {pointerId:3,clientX:13,clientY:19}
  assert.equal(isTap(start,end),true)
  assert.equal(isTap({...start,moved:true},end),false)
  assert.equal(isTap(start,{...end,pointerId:4}),false)
  assert.equal(isTap(start,{...end,clientY:21}),false)
})

test('all 14 pins stay reachable at mobile size and maximum zoom without hit-target collisions', () => {
  const {zones} = createFixtureSnapshot()
  for (const [level,ids] of Object.entries(ZONES_BY_LEVEL)) {
    for (const width of [300,370,652]) for (const zoom of [1,2.5]) for (const plan of [true,false]) {
      const pins = layoutZonePins(zones, level, {angle:48,plan,zoom}, width)
      assert.deepEqual(pins.map(p => p.id),ids)
      for (const [i,p] of pins.entries()) {
        assert.ok(p.x >= p.half && p.x <= width-p.half && p.y >= 22 && p.y <= width/1.23-22)
        for (const q of pins.slice(i+1)) assert.ok(Math.abs(p.x-q.x) >= p.half+q.half || Math.abs(p.y-q.y) >= 44)
      }
    }
  }
})
