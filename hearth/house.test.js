import test from 'node:test'
import assert from 'node:assert/strict'
import { energy,totals,stack,clockAt,forecastDays,setMode,watts,render,zones,layers } from './src/house.js'
test('every hour balances and no simultaneous import & export',()=>{
  assert.equal(energy.length,16)
  for(const [imp,pv,sold,use] of energy){
    assert.equal(imp+pv-sold,use)
    assert.equal(Math.min(imp,sold),0)
    assert.ok(imp>=0&&sold>=0&&sold<=pv)
  }
  assert.deepEqual(totals,[6460,11910,-5350])
  for(const [i,[imp,pv,sold,use]] of energy.entries()){
    const [base,top,out]=stack[i]
    assert.equal(base,imp)
    assert.equal(top,imp+pv)
    assert.equal(out,-sold)
    assert.equal(top+out,use)
  }
})
test('Paris clock follows local midnight and daylight saving time',()=>{
  assert.equal(clockAt(new Date('2026-12-21T23:03:00Z')).time,'00:03')
  assert.equal(clockAt(new Date('2026-06-22T13:45:00Z')).time,'15:45')
})
test('heating & cooling are exclusive, togglable, indoor only',()=>{
  const h={modes:zones.map(()=>0),levels:zones.map(()=>0),movie:false}
  const base=watts(h)
  setMode(h,0,1);assert.equal(h.modes[0],1);assert.ok(watts(h)>base)
  setMode(h,0,2);assert.equal(h.modes[0],2)
  setMode(h,0,2);assert.equal(watts(h),base)
  for(let id of [9,10,11,12,13]){setMode(h,id,1);assert.equal(h.modes[id],0)}
})
test('all views render visible pixels',()=>{
  for(let level=0;level<4;level++)for(let top of [true,false]){
    const pixels=render(246,200,{level,selected:layers[level][0],levels:zones.map(()=>65),open:zones.map(()=>80)},-32,top)
    assert.ok(pixels.filter((v,j)=>j%4===3&&v>0).length>6000)
  }
})

test('forecast calendar uses Paris dates across New Year and DST',()=>{
  const ny=forecastDays(new Date('2026-12-30T23:15:00Z'))
  assert.deepEqual(ny.map(x=>x.date),['2026-12-31','2027-01-01','2027-01-02','2027-01-03','2027-01-04'])
  assert.deepEqual(ny.map(x=>x.label),['Today','Fri','Sat','Sun','Mon'])
  for(const stamp of ['2026-03-28T22:30:00Z','2026-10-24T22:30:00Z']){
    const days=forecastDays(new Date(stamp))
    assert.equal(new Set(days.map(d=>d.date)).size,5)
    assert.ok(days.every(d=>d.low<=d.high && d.rain>=0 && d.rain<=100 && d.wind>=0))
  }
})
