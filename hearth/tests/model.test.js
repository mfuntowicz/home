import {test} from 'bun:test'
import assert from 'node:assert/strict'
import example from '../tools/example.json' with {type: 'json'}
import {compileModel, diagnosticOverlay, serializeModel} from '../tools/model.js'

const trace = () => structuredClone(example)

test('one metric cutaway centers the entire synthetic room, walls, opening and pin', () => {
  const model = compileModel(trace())
  assert.equal(model.schema, 1)
  assert.equal(model.units, 'm')
  assert.equal(model.level, 'example')
  assert.equal(model.floorZ, 0)
  assert.deepEqual(model.viewCenter_m, [2, 1.5])
  assert.deepEqual(model.rooms[0].outline_m, [[-2,-1.5],[2,-1.5],[2,1.5],[-2,1.5]])
  assert.deepEqual(model.anchors, [{id: 'sample.temp', zone: 'sample.room', xyz_m: [0,0,1.1]}])
  assert.deepEqual(model.walls.map(w => w.id), ['east', 'north', 'south', 'west'])
  const south = model.walls.find(w => w.id === 'south')
  assert.deepEqual([south.a, south.b, south.thickness, south.height], [[-2,1.5],[2,1.5],0.17,2.54])
  const window = model.openings[0]
  assert.deepEqual([window.wall, window.kind, window.offset, window.width, window.sill, window.head],
    ['south', 'window', 1.2, 1.6, 0.7, 2.24])
  assert.deepEqual([window.a, window.b], [[-0.8,1.5],[0.8,1.5]])
  const svg = diagnosticOverlay(model)
  assert.match(svg, /<svg /)
  assert.match(svg, /sample\.temp/)
  assert.doesNotMatch(svg, /<script|href=|origin_px/)
})

test('trace rotation, winding, vertex start and source ordering do not change the serialized model', () => {
  const data = trace()
  const rotate = ([x,y]) => [200-y,x]
  data.x_axis_px = rotate(data.x_axis_px)
  data.check_px = rotate(data.check_px)
  const room = data.rooms[0]
  room.outline_px = room.outline_px.map(rotate).reverse()
  room.outline_px.push(room.outline_px.shift())
  room.anchors[0].xy_px = rotate(room.anchors[0].xy_px)
  for (const wall of data.walls.reverse()) {
    wall.a_px = rotate(wall.a_px)
    wall.b_px = rotate(wall.b_px)
  }
  const encoded = serializeModel(compileModel(data))
  assert.equal(encoded, serializeModel(compileModel(example)))
  assert.doesNotMatch(encoded, /_px|device|binding/)
  data.openings[0].width = 1.5
  assert.notEqual(compileModel(data).modelVersion, compileModel(example).modelVersion)
})

test('registration preserves shared wall ownership, world placement and relative room distances', () => {
  const data = trace()
  data.registration = {translation_m: [8,4], rotationDeg: 90}
  data.floorZ = 3.2
  data.rooms.push({id: 'sample.annex', outline_px: [[500,100],[700,100],[700,400],[500,400]],
    anchors: [{id: 'sample.rh', xy_px: [600,250], z_m: 1.2}]})
  for (const [id, a_px, b_px] of [
    ['annex.north',[500,100],[700,100]], ['annex.south',[500,400],[700,400]], ['annex.east',[700,100],[700,400]]
  ]) data.walls.push({id, a_px, b_px, thickness: 0.17, height: 2.54})
  const model = compileModel(data)
  assert.deepEqual(model.viewCenter_m, [6.5,7])
  assert.equal(model.floorZ, 3.2)
  assert.deepEqual(model.anchors.map(a => a.xyz_m), [[0,2,1.2],[0,-1,1.1]])
  assert.deepEqual(model.walls.find(w => w.id === 'east').zones, ['sample.annex','sample.room'])
  data.rooms.reverse()
  assert.equal(serializeModel(compileModel(data)), serializeModel(model))
})

test('independent Y check and wall endpoint snapping enforce their own metric tolerances', () => {
  const data = trace()
  data.check_px = [103,400]
  data.walls[0].a_px[0] += 0.5
  assert.equal(serializeModel(compileModel(data)), serializeModel(compileModel(example)))
  data.check_px = [103.01,400]
  assert.throws(() => compileModel(data), /Y control/)
  data.check_px = [100,400]
  data.walls[0].a_px[0] += 0.1
  assert.throws(() => compileModel(data), /wall|perimeter/)
})

test('bad controls, polygons, ownership, dimensions, openings and device references fail closed', () => {
  for (const [change, problem] of [
    [d => d.distance_m = 0, /baseline/],
    [d => d.x_axis_px = d.origin_px, /baseline/],
    [d => d.units = 'ft', /units/],
    [d => d.rooms[0].outline_px[0][0] = NaN, /finite/],
    [d => d.rooms[0].outline_px.reverse().splice(0,2,[100,100],[500,100]), /vertex|ring|outline/],
    [d => d.rooms[0].outline_px = [[100,100],[500,400],[100,400],[500,100]], /cross|area|outline/],
    [d => d.rooms.push({id:'overlap', outline_px:[[200,200],[600,200],[600,300],[200,300]]}), /overlap|cross/],
    [d => d.rooms[0].anchors[0].xy_px = [501,250], /outside/],
    [d => d.rooms[0].anchors[0].id = 'south', /duplicate/],
    [d => d.rooms[0].anchors[0].z_m = Infinity, /finite/],
    [d => d.walls[0].id = ' ', /ID/],
    [d => d.walls[0].height = -1, /height/],
    [d => d.walls[0].thickness = 0, /thickness/],
    [d => d.walls[0].a_px = d.walls[0].b_px, /wall/],
    [d => d.walls.pop(), /perimeter/],
    [d => d.walls.push({...d.walls[0], id:'another'}), /ambiguous|duplicate/],
    [d => d.openings[0].wall = 'roof', /wall/],
    [d => d.openings[0].offset = 3, /outside/],
    [d => d.openings[0].width = -1, /width/],
    [d => d.openings[0].head = 3, /height|outside/],
    [d => d.openings[0].sill = 2.24, /height|outside/],
    [d => d.openings.push({...d.openings[0], id:'collision'}), /overlap/],
    [d => d.devices = [{id:'sensor.orphan', zone:'missing'}], /device|binding/]
  ]) {
    const data = trace()
    change(data)
    assert.throws(() => compileModel(data), problem)
  }
})

test('concave floors do not fill the notch; angled openings follow their directed wall', () => {
  const data = trace()
  const ring = [[100,100],[500,100],[500,400],[300,200],[100,400]]
  data.rooms[0].outline_px = ring
  data.rooms[0].anchors[0].xy_px = [100,250]
  data.walls = ring.map((a_px,i) => ({id:'side.'+i,a_px,b_px:ring[(i+1)%ring.length],thickness:0.17,height:2.54}))
  data.openings[0].wall = 'side.2'
  data.openings[0].offset = 0
  data.openings[0].width = Math.SQRT2
  const model = compileModel(data)
  const {triangles,outline_m} = model.rooms[0]
  const area = triangles.reduce((sum,[a,b,c]) => {
    const [x,y] = outline_m[a], [u,v] = outline_m[b], [s,t] = outline_m[c]
    return sum + Math.abs((u-x)*(t-y)-(v-y)*(s-x))/2
  },0)
  assert.equal(area,8)
  assert.deepEqual(model.openings[0].a,[2,1.5])
  assert.deepEqual(model.openings[0].b,[1,0.5])
  assert.deepEqual(model.anchors[0].xyz_m,[-2,0,1.1])
})
