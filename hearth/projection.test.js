import test from 'node:test'
import assert from 'node:assert/strict'
import {camera,render,zones,layers} from './src/house.js'

test('each zone has exactly one layer and projects inside the camera',()=>{
  assert.deepEqual(layers.flat().sort((a,b)=>a-b),zones.map((_,i)=>i))
  for (const [level,ids] of layers.entries()) {
    for (const top of [true,false]) for(let angle=-180;angle<180;angle+=5) {
      const cam=camera(angle,top,level)
      for (const id of ids) {
        const [u,v,d]=cam.project(zones[id].slice(3))
        assert.ok(u>0&&u<1&&v>0&&v<1&&Number.isFinite(d),JSON.stringify({level,angle,id,u,v,d}))
        if(top) assert.deepEqual([u,v,d],camera(0,true,level).project(zones[id].slice(3)))
      }
    }
  }
})

test('living room lights, blinds and camera have independent visible effects',()=>{
  const h={level:1,selected:0,levels:zones.map(()=>0),open:zones.map(()=>100),movie:false}
  const frame=(angle=-32)=>render(369,300,h,angle,false)
  const base=frame()
  assert.deepEqual(frame(),base)
  assert.ok(base.some((v,i)=>v!==base[(i+4)%base.length]))
  const changed=other=>assert.ok(base.some((v,i)=>v!==other[i]))
  changed(frame(30))
  h.levels[0]=100
  changed(frame())
  h.levels[0]=0
  h.open[0]=0
  changed(frame())
})
