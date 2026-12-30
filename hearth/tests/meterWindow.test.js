import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {energyWindow} from '../src/lib/domain/meterWindow.js'

const MIN = 60_000
const WINDOW = 24 * 60 * MIN
const NOW = Date.UTC(2026, 11, 29, 12)

const near = (actual, expected, message = '') => {
  assert.equal(typeof actual, 'number', message || 'expected a measured number')
  assert.ok(Math.abs(actual - expected) < 1e-6, `${message} expected ${expected}, got ${actual}`)
}

const zero = (at) => ({at, importWh: 0, solarWh: 0, exportWh: 0})

test('empty and malformed input produces a fixed 24h window of unobserved buckets', () => {
  for (const samples of [[], undefined, null, [null, {at: NaN, importWh: 1}, {at: NOW, importWh: null, solarWh: null, exportWh: null}]]) {
    const view = energyWindow(samples, NOW)
    assert.equal(view.end, NOW)
    assert.equal(view.start, NOW - WINDOW)
    assert.equal(view.intervals.length, 96)
    assert.equal(view.intervals[0].at, view.start + 15 * MIN)
    assert.equal(view.intervals.at(-1).at, NOW)
    assert.deepEqual(view.totals, {importWh: null, solarWh: null, exportWh: null})
    assert.equal(view.coverageMs, 0)
    for (const interval of view.intervals)
      assert.deepEqual(interval, {at: interval.at, importWh: null, solarWh: null, exportWh: null})
  }
})

test('minute cadence accumulates measured Wh into rolling 15m buckets ending at now', () => {
  const samples = []
  for (let i = 0; i <= 30; i++)
    samples.push({at: NOW - 30 * MIN + i * MIN, importWh: i * 2, solarWh: i * 5, exportWh: i})
  const view = energyWindow(samples, NOW)
  assert.equal(view.start, NOW - WINDOW)
  assert.equal(view.end, NOW)
  assert.equal(view.intervals.length, 96)
  assert.equal(view.intervals.at(-1).at, NOW)
  const earlier = view.intervals[93]
  assert.deepEqual(earlier, {at: earlier.at, importWh: null, solarWh: null, exportWh: null})
  const first = view.intervals[94]
  const last = view.intervals[95]
  near(first.importWh, 30, 'bucket 94 import')
  near(first.solarWh, 75, 'bucket 94 solar')
  near(first.exportWh, 15, 'bucket 94 export')
  near(last.importWh, 30, 'bucket 95 import')
  near(last.solarWh, 75, 'bucket 95 solar')
  near(last.exportWh, 15, 'bucket 95 export')
  near(view.totals.importWh, 60, 'total import')
  near(view.totals.solarWh, 150, 'total solar')
  near(view.totals.exportWh, 30, 'total export')
  assert.equal(view.coverageMs, 30 * MIN)
  near(view.totals.importWh, first.importWh + last.importWh, 'totals sum intervals')
})

test('measured deltas split fractionally across straddled bucket boundaries', () => {
  const samples = [
    zero(NOW - 16 * MIN),
    {at: NOW - 14 * MIN, importWh: 20, solarWh: 10, exportWh: 4}
  ]
  const view = energyWindow(samples, NOW)
  for (const index of [94, 95]) {
    const bucket = view.intervals[index]
    near(bucket.importWh, 10, `bucket ${index} import`)
    near(bucket.solarWh, 5, `bucket ${index} solar`)
    near(bucket.exportWh, 2, `bucket ${index} export`)
  }
  assert.equal(view.intervals[93].importWh, null)
  near(view.totals.importWh, 20)
  near(view.totals.solarWh, 10)
  near(view.totals.exportWh, 4)
  assert.equal(view.coverageMs, 2 * MIN)
})

test('rolling 24h ignores older data and covers exactly 24h at 5m cadence', () => {
  const samples = []
  for (let i = 0; i <= 300; i++) {
    const at = NOW - 25 * 60 * MIN + i * 5 * MIN
    samples.push({at, importWh: i, solarWh: 0, exportWh: 0})
  }
  const view = energyWindow(samples, NOW)
  assert.equal(view.intervals.length, 96)
  for (const interval of view.intervals) {
    near(interval.importWh, 3, 'each 15m bucket receives three 5m deltas')
    assert.equal(interval.solarWh, 0)
    assert.equal(interval.exportWh, 0)
  }
  near(view.totals.importWh, 288, 'older than 24h is excluded')
  assert.equal(view.totals.solarWh, 0)
  assert.equal(view.totals.exportWh, 0)
  assert.equal(view.coverageMs, WINDOW)
  // Opening the page between polls shouldn't turn a full measured day into
  // a partial one or shrink the latest interval as the browser clock ticks.
  const between = energyWindow(samples, NOW + 5_000)
  assert.equal(between.end, NOW)
  assert.equal(between.coverageMs, WINDOW)
  assert.deepEqual(between.totals, view.totals)
  assert.equal(energyWindow(samples, NOW + 2 * MIN).end, NOW + 2 * MIN)
})

test('a sample pair straddling the window start contributes only its in-window fraction', () => {
  const start = NOW - WINDOW
  const samples = [
    {at: start - 7 * MIN, importWh: 0, solarWh: 0, exportWh: 0},
    {at: start - 2 * MIN, importWh: 50, solarWh: 0, exportWh: 0},
    {at: start + 2 * MIN, importWh: 90, solarWh: 0, exportWh: 0}
  ]
  const view = energyWindow(samples, NOW)
  near(view.intervals[0].importWh, 20, 'half of the 40 Wh delta lies in the window')
  assert.equal(view.intervals[0].solarWh, 0)
  assert.equal(view.intervals[0].exportWh, 0)
  assert.equal(view.intervals[1].importWh, null)
  near(view.totals.importWh, 20)
  assert.equal(view.totals.solarWh, 0)
  assert.equal(view.totals.exportWh, 0)
  assert.equal(view.coverageMs, 2 * MIN)
})

test('measured zero is distinguished from an unmeasured null channel', () => {
  const samples = [
    {at: NOW - 2 * MIN, importWh: 500, solarWh: null, exportWh: 0},
    {at: NOW - MIN, importWh: 500, solarWh: null, exportWh: 0},
    {at: NOW, importWh: 500, solarWh: null, exportWh: 0}
  ]
  const view = energyWindow(samples, NOW)
  const last = view.intervals[95]
  assert.equal(last.importWh, 0)
  assert.equal(last.solarWh, null)
  assert.equal(last.exportWh, 0)
  assert.equal(view.intervals[94].importWh, null)
  assert.equal(view.totals.importWh, 0)
  assert.equal(view.totals.solarWh, null)
  assert.equal(view.totals.exportWh, 0)
  assert.equal(view.coverageMs, 2 * MIN)
})

test('gaps over 5 minutes neither count counter jumps nor bridge unobserved buckets', () => {
  const samples = [
    zero(NOW - 60 * MIN),
    {at: NOW - 54 * MIN, importWh: 100, solarWh: 0, exportWh: 0},
    {at: NOW - 53 * MIN, importWh: 110, solarWh: 0, exportWh: 0},
    {at: NOW - 20 * MIN, importWh: 500, solarWh: 0, exportWh: 0},
    {at: NOW - 19 * MIN, importWh: 520, solarWh: 0, exportWh: 0}
  ]
  const view = energyWindow(samples, NOW)
  assert.equal(view.intervals[92].importWh, 10)
  assert.equal(view.intervals[93].importWh, null)
  assert.equal(view.intervals[92].solarWh, 0)
  assert.equal(view.intervals[93].solarWh, null)
  assert.equal(view.intervals[94].importWh, 20)
  assert.equal(view.intervals[95].importWh, null)
  near(view.totals.importWh, 30)
  assert.equal(view.totals.solarWh, 0)
  assert.equal(view.totals.exportWh, 0)
  assert.equal(view.coverageMs, 2 * MIN)
})

test('whole-meter counter reset drops the unknown reset segment and resumes after it', () => {
  const samples = [
    {at: NOW - 22 * MIN, importWh: 900, solarWh: 400, exportWh: 50},
    {at: NOW - 21 * MIN, importWh: 910, solarWh: 410, exportWh: 55},
    {at: NOW - 20 * MIN, importWh: 3, solarWh: 2, exportWh: 0},
    {at: NOW - 19 * MIN, importWh: 8, solarWh: 6, exportWh: 1}
  ]
  const view = energyWindow(samples, NOW)
  const bucket = view.intervals[94]
  near(bucket.importWh, 15, 'pre-reset and post-reset deltas only')
  near(bucket.solarWh, 14)
  near(bucket.exportWh, 6)
  for (const interval of view.intervals)
    for (const key of ['importWh', 'solarWh', 'exportWh'])
      assert.ok(interval[key] === null || interval[key] >= 0, 'never emit negative energy')
  near(view.totals.importWh, 15)
  near(view.totals.solarWh, 14)
  near(view.totals.exportWh, 6)
  assert.equal(view.coverageMs, 2 * MIN)
})

test('an individual channel reset only hides that channel for the reset segment', () => {
  const samples = [
    {at: NOW - 10 * MIN, importWh: 100, solarWh: 200, exportWh: 50},
    {at: NOW - 9 * MIN, importWh: 110, solarWh: 5, exportWh: 55},
    {at: NOW - 8 * MIN, importWh: 115, solarWh: 9, exportWh: 60}
  ]
  const view = energyWindow(samples, NOW)
  const bucket = view.intervals[95]
  near(bucket.importWh, 15)
  near(bucket.solarWh, 4, 'only the post-reset solar delta is measured')
  near(bucket.exportWh, 10)
  near(view.totals.importWh, 15)
  near(view.totals.solarWh, 4)
  near(view.totals.exportWh, 10)
  assert.equal(view.coverageMs, 2 * MIN, 'the other channels keep the interval usable')
})

test('duplicate timestamps keep the last occurrence and out-of-order input is sorted without mutation', () => {
  const samples = [
    {at: NOW - 2 * MIN, importWh: 20, solarWh: 10, exportWh: 0},
    {at: NOW - 3 * MIN, importWh: 10, solarWh: 5, exportWh: 0},
    {at: NOW - MIN, importWh: 30, solarWh: 15, exportWh: 0},
    {at: NOW - MIN, importWh: 40, solarWh: 20, exportWh: 0},
    {at: NOW, importWh: 50, solarWh: 25, exportWh: 0}
  ]
  const original = structuredClone(samples)
  const view = energyWindow(samples, NOW)
  assert.deepEqual(samples, original)
  const bucket = view.intervals[95]
  near(bucket.importWh, 40)
  near(bucket.solarWh, 20)
  assert.equal(bucket.exportWh, 0)
  near(view.totals.importWh, 40)
  near(view.totals.solarWh, 20)
  assert.equal(view.totals.exportWh, 0)
  assert.equal(view.coverageMs, 3 * MIN)
})

test('latest sample within clock skew anchors end and start, while far-future samples are ignored', () => {
  const nearFuture = NOW + 30_000
  const skewed = energyWindow([
    zero(NOW - 4 * MIN),
    {at: nearFuture, importWh: 45, solarWh: 0, exportWh: 0}
  ], NOW)
  assert.equal(skewed.end, nearFuture)
  assert.equal(skewed.start, nearFuture - WINDOW)
  assert.equal(skewed.intervals.at(-1).at, nearFuture)
  assert.equal(skewed.intervals[0].at, skewed.start + 15 * MIN)
  near(skewed.intervals[95].importWh, 45)
  assert.equal(skewed.totals.importWh, 45)
  assert.equal(skewed.coverageMs, 270_000)

  const future = energyWindow([
    zero(NOW - 4 * MIN),
    {at: NOW - MIN, importWh: 10, solarWh: 0, exportWh: 0},
    {at: NOW + 10 * MIN, importWh: 1000, solarWh: 0, exportWh: 0}
  ], NOW)
  assert.equal(future.end, NOW)
  assert.equal(future.start, NOW - WINDOW)
  assert.equal(future.intervals.at(-1).at, NOW)
  near(future.intervals[95].importWh, 10)
  near(future.totals.importWh, 10)
  assert.equal(future.coverageMs, 3 * MIN)
})

test('early partial coverage keeps the first partial bucket near the right edge and leaves earlier buckets null', () => {
  const samples = [
    zero(NOW - MIN),
    {at: NOW, importWh: 6, solarWh: 12, exportWh: 3}
  ]
  const view = energyWindow(samples, NOW)
  assert.equal(view.intervals.length, 96)
  for (let index = 0; index < 95; index++) {
    const interval = view.intervals[index]
    assert.deepEqual(interval, {at: interval.at, importWh: null, solarWh: null, exportWh: null})
  }
  const first = view.intervals[95]
  near(first.importWh, 6)
  near(first.solarWh, 12)
  near(first.exportWh, 3)
  assert.equal(first.at, NOW)
  assert.equal(view.coverageMs, MIN)
  near(view.totals.importWh, 6)
  near(view.totals.solarWh, 12)
  near(view.totals.exportWh, 3)
})

test('Europe/Paris DST keeps a fixed 24h UTC domain and 15m UTC buckets', () => {
  const dstNow = Date.UTC(2026, 2, 29, 12)
  const before = Date.UTC(2026, 2, 29, 0, 59)
  const after = Date.UTC(2026, 2, 29, 1, 1)
  const view = energyWindow([
    zero(before),
    {at: after, importWh: 2, solarWh: 4, exportWh: 1}
  ], dstNow)
  assert.equal(view.end - view.start, WINDOW)
  assert.equal(view.intervals.length, 96)
  assert.equal(view.intervals.at(-1).at, dstNow)
  const firstIndex = Math.floor((before - view.start) / (15 * MIN))
  near(view.intervals[firstIndex].importWh, 1)
  near(view.intervals[firstIndex + 1].importWh, 1)
  near(view.totals.importWh, 2)
  near(view.totals.solarWh, 4)
  near(view.totals.exportWh, 1)
  assert.equal(view.coverageMs, 2 * MIN)
})

test('hourly stacks combine four quarters without shifting the rolling window, losing partial hours or filling gaps', () => {
  const samples = Array.from({length:66}, (_, i) => ({
    at:NOW - (65-i)*MIN, importWh:20*i, solarWh:10*i, exportWh:3*i
  }))
  const hourly = energyWindow(samples, NOW, 60)
  const quarters = energyWindow(samples, NOW, 15)
  assert.equal(hourly.intervals.length,24)
  assert.equal(quarters.intervals.length,96)
  assert.deepEqual(hourly.totals,quarters.totals)
  assert.deepEqual(hourly.intervals.at(-1),{at:NOW,importWh:1200,solarWh:600,exportWh:180})
  assert.deepEqual(hourly.intervals.at(-2),{at:NOW-60*MIN,importWh:100,solarWh:50,exportWh:15})
  assert.equal(hourly.intervals.at(-3).importWh,null)
})
