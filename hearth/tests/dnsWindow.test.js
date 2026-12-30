import test from 'node:test'
import assert from 'node:assert/strict'
import {dnsWindow} from '../src/lib/domain/dnsWindow.js'

const minute = 60_000
const start = Date.parse('2026-03-28T15:27:00Z')
const last = start + 1439 * minute
const now = last + 17_000

test('rolling Paris spring day preserves all 1440 UTC minutes and identical signed-chart counts at either resolution',() => {
  const rows = Array.from({length:1440},(_,i) => [start+i*minute,10,7,2])
  for (const minutes of [60,15]) {
    const period = dnsWindow(rows,now,minutes)
    assert.equal(period.start,start)
    assert.equal(period.end,last+minute)
    assert.equal(period.intervals.length,1440/minutes)
    assert.equal(period.coverage,1440)
    assert.deepEqual(period.totals,{queries:14400,served:10080,blocked:2880})
    assert.equal(period.stale,false)
    for (const [i,bar] of period.intervals.entries()) {
      assert.equal(bar.start,start+i*minutes*minute)
      assert.equal(bar.coverage,minutes)
      assert.equal(bar.served,7*minutes)
      assert.equal(bar.blocked,2*minutes)
    }
  }
})

test('sparse and aging windows keep measured zero, clipping, gaps and half-open boundaries distinct',() => {
  const rows = [[start-minute,44,22,22],[start,0,0,0],[start+14*minute,0,0,0],[start+15*minute,8,6,1],
    [last-minute,12,8,3],[last,4,0,4],[last+minute,99,80,10]]
  const {intervals,totals,coverage} = dnsWindow(rows,now,15)
  assert.equal(coverage,5)
  assert.deepEqual(totals,{queries:24,served:14,blocked:8})
  assert.equal(intervals[0].queries,0)
  assert.equal(intervals[0].coverage,2)
  assert.equal(intervals[1].queries,8)
  assert.equal(intervals[2].queries,null)
  assert.equal(intervals[2].coverage,0)
  assert.equal(intervals[95].queries,16)
  assert.equal(intervals[95].blocked,7)
  assert.equal(dnsWindow(rows,now+10*minute,60).stale,true)
  const empty = dnsWindow(rows,now+1442*minute,60)
  assert.equal(empty.coverage,0)
  assert.equal(empty.totals,null)
})
