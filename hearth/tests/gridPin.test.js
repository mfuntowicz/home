import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {camera} from '../src/house.js'
import {createFixtureSnapshot} from '../src/lib/domain/fixtures.js'
import {GRID_ANCHOR, gridPinView, layoutZonePins} from '../src/lib/domain/viewModel.js'

const pose = {angle:-32, plan:false, zoom:1}

test('only a configured exterior gets the extra grid pin', () => {
  const {zones} = createFixtureSnapshot()
  const pins = layoutZonePins(zones, 'outside', pose, 340)
  assert.deepEqual(pins.map(pin => pin.id), ['outside.solar', 'outside.garden', 'outside.porch'])
  assert.deepEqual(layoutZonePins(zones, 'outside', pose, 340, {hasGrid:false}), pins)
  assert.deepEqual(layoutZonePins(zones, 'outside', pose, 340, {}), pins)
  for (const levelId of ['ground', 'upstairs', 'basement']) {
    assert.deepEqual(
      layoutZonePins(zones, levelId, pose, 340, {hasGrid:true}).map(pin => pin.id),
      layoutZonePins(zones, levelId, pose, 340).map(pin => pin.id),
      levelId + ' has no grid pin'
    )
  }
})

test('grid pin labels preserve exact signed magnitude and unavailable states', () => {
  assert.equal(gridPinView(false, 700), null)
  assert.equal(gridPinView(false, null), null)

  const importing = gridPinView(true, 700)
  assert.equal(importing.id, 'grid')
  assert.equal(importing.grid, 'import')
  assert.equal(importing.reading, 'Grid import · 700 W')
  assert.equal(importing.icon, 'grid')
  assert.match(importing.ariaLabel, /Grid import · 700 W/)
  assert.match(importing.title, /Grid import · 700 W/)

  const exporting = gridPinView(true, -12345)
  assert.equal(exporting.grid, 'export')
  assert.equal(exporting.reading, 'Grid export · 12345 W')
  assert.match(exporting.ariaLabel, /Grid export · 12345 W/)

  const balanced = gridPinView(true, 0)
  assert.equal(balanced.grid, 'balanced')
  assert.equal(balanced.reading, 'Grid balanced · 0 W')

  for (const unknown of [null, undefined, Number.NaN, Number.POSITIVE_INFINITY]) {
    const pin = gridPinView(true, unknown)
    assert.equal(pin.grid, 'unavailable')
    assert.equal(pin.reading, 'Grid unavailable')
    assert.match(pin.ariaLabel, /Grid unavailable/)
  }
})

test('grid pin follows the front gate service point through camera angle, plan and zoom', () => {
  const {zones} = createFixtureSnapshot()
  for (const current of [
    {angle:-32, plan:false, zoom:1},
    {angle:48, plan:true, zoom:1},
    {angle:120, plan:false, zoom:2.5}
  ]) {
    const pins = layoutZonePins(zones, 'outside', current, 340, {hasGrid:true})
    assert.equal(pins.length, 4)
    const grid = pins.find(pin => pin.id === 'grid')
    assert.ok(grid, 'grid pin present near the front gate')
    const width = 340, height = width / 1.23
    const [u, v] = camera(current.angle, current.plan, 0).project(GRID_ANCHOR)
    const expectedX = (0.5 + (u - 0.5) * current.zoom) * width
    const expectedY = (0.5 + (v - 0.5) * current.zoom) * height
    assert.ok(Math.abs(grid.sourceX - expectedX) < 1e-9)
    assert.ok(Math.abs(grid.sourceY - expectedY) < 1e-9)
    assert.ok(grid.x >= grid.half && grid.x <= width - grid.half)
    assert.ok(grid.y >= 22 && grid.y <= height - 22)
  }
})

test('grid pin shares collision layout with exterior pins at narrow widths', () => {
  const {zones} = createFixtureSnapshot()
  for (const width of [300, 340, 370, 652]) {
    for (const current of [
      {angle:-32, plan:false, zoom:1},
      {angle:48, plan:true, zoom:1},
      {angle:48, plan:false, zoom:2.5}
    ]) {
      const pins = layoutZonePins(zones, 'outside', current, width, {hasGrid:true})
      assert.deepEqual(pins.map(pin => pin.id), ['outside.solar', 'outside.garden', 'outside.porch', 'grid'])
      const height = width / 1.23
      for (const pin of pins) {
        assert.ok(pin.x >= pin.half && pin.x <= width - pin.half, width + ' width bounds')
        assert.ok(pin.y >= 22 && pin.y <= height - 22, width + ' height bounds')
      }
      for (const [i, pin] of pins.entries()) {
        for (const other of pins.slice(i + 1)) {
          assert.ok(
            Math.abs(pin.x - other.x) >= pin.half + other.half || Math.abs(pin.y - other.y) >= 44,
            `${width}px ${pin.id} overlaps ${other.id}`
          )
        }
      }
    }
  }
})
