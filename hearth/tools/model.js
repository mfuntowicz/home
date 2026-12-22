// Offline trace compiler. All distances below are metres after calibration.
const SNAP = 0.005
const EPS = 1e-8
const round = value => Math.round(value * 10000) / 10000 || 0
const comparePoint = (a, b) => a[0] - b[0] || a[1] - b[1]
const byId = (a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0
const distance = (a, b) => Math.hypot(a[0] - b[0], a[1] - b[1])
const cross = (a, b, p) => (b[0]-a[0]) * (p[1]-a[1]) - (b[1]-a[1]) * (p[0]-a[0])
const between = (a, b, p) => Math.abs(cross(a,b,p)) < EPS &&
  p.every((v, i) => v >= Math.min(a[i],b[i]) && v <= Math.max(a[i],b[i]))
const crosses = (a, b, c, d) => cross(a,b,c)*cross(a,b,d) < -EPS && cross(c,d,a)*cross(c,d,b) < -EPS

function requireValid(condition, message) {
  if (!condition) throw new RangeError(message)
}
function number(n, label) {
  requireValid(Number.isFinite(n), `${label} must be finite`)
  return n
}
function metric(n, label, min = 0) {
  requireValid(number(n, label) >= min && n <= 1000, `${label} outside metric bounds`)
  return round(n)
}
function pair(point) {
  requireValid(Array.isArray(point) && point.length === 2, 'expected a coordinate pair')
  point.forEach(n => number(n, 'coordinate'))
  return point
}
function list(items, label, min = 0, max = 2048) {
  requireValid(Array.isArray(items) && items.length >= min && items.length <= max, `invalid ${label} collection`)
  return items
}
function id(value) {
  requireValid(typeof value === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(value), 'invalid ID')
  return value
}
function geometryOnly(record) {
  requireValid(record && typeof record === 'object' && !Array.isArray(record), 'expected a geometry object')
  requireValid(!Object.keys(record).some(key => /^(?:device|entit|binding)/i.test(key)), 'device bindings do not belong in geometry')
}

function projection(data) {
  const [ox,oy] = pair(data.origin_px)
  const [bx,by] = pair(data.x_axis_px)
  const length = Math.hypot(bx-ox,by-oy)
  requireValid(Number.isFinite(length) && length > 0 && number(data.distance_m, 'baseline') > 0, 'positive baseline required')
  const ux = (bx-ox)/length, uy = (by-oy)/length, scale = data.distance_m/length
  function calibrated(point) {
    const [px,py] = pair(point)
    const x = px-ox, y = py-oy
    return [scale*(x*ux+y*uy), scale*(-x*uy+y*ux)]
  }
  const check = number(data.check_y_m, 'Y control')
  requireValid(check > 0 && distance(calibrated(data.check_px), [0,check]) <= Math.max(0.03,0.01*check) + EPS,
    'Y control exceeds tolerance; rectify or remeasure')
  const registration = data.registration ?? {}
  geometryOnly(registration)
  const [tx,ty] = pair(registration.translation_m ?? [0,0])
  const angle = number(registration.rotationDeg ?? 0, 'registration angle') * Math.PI / 180
  const cos = Math.cos(angle), sin = Math.sin(angle)
  return point => {
    const [x,y] = calibrated(point)
    return [metric(tx+x*cos-y*sin, 'registered x', -1000), metric(ty+x*sin+y*cos, 'registered y', -1000)]
  }
}

function edges(ring) {
  return ring.map((a,i) => [a, ring[(i+1) % ring.length]])
}
function canonicalRing(ring) {
  requireValid(new Set(ring).size === ring.length, 'repeated outline vertex')
  const sides = edges(ring)
  let area = 0
  for (const [i,[a,b]] of sides.entries()) {
    const prev = ring[(i+ring.length-1) % ring.length]
    requireValid(!between(prev,a,b) && !between(a,b,prev), 'backtracking outline')
    area += a[0]*b[1]-a[1]*b[0]
    for (let j=i+2; j<sides.length; j++) {
      if (!i && j === sides.length-1) continue
      const [c,d] = sides[j]
      requireValid(!(crosses(a,b,c,d) || between(a,b,c) || between(a,b,d) || between(c,d,a) || between(c,d,b)), 'crossing room outline')
    }
  }
  requireValid(Math.abs(area) > 1e-6, 'zero area room')
  if (area < 0) ring.reverse()
  let start = 0
  for (let i=1; i<ring.length; i++) if (comparePoint(ring[i],ring[start]) < 0) start = i
  return ring.slice(start).concat(ring.slice(0,start))
}
function contains(sides, point, boundary) {
  const [x,y] = point
  let inside = false
  for (const [a,b] of sides) {
    if (between(a,b,point)) return boundary
    if ((a[1]>y) !== (b[1]>y) && x < a[0]+(b[0]-a[0])*(y-a[1])/(b[1]-a[1])) inside = !inside
  }
  return inside
}

// A triangle fan would fill notches in concave rooms. Keep original outline
// indices for floor triangles so selection borders never include interior seams.
function triangulate(ring) {
  const remaining = ring.map((_,i) => i)
  const triangles = []
  while (remaining.length >= 3) {
    const n = remaining.length
    for (let i=0; i<n; i++) {
      const p = remaining[(i+n-1)%n], q = remaining[i], r = remaining[(i+1)%n]
      const a = ring[p], b = ring[q], c = ring[r]
      const area = cross(a,b,c)
      if (area < -EPS) continue
      if (area > EPS) {
        if (remaining.some(j => j!==p && j!==q && j!==r && cross(a,b,ring[j])>=-EPS &&
          cross(b,c,ring[j])>=-EPS && cross(c,a,ring[j])>=-EPS)) continue
        triangles.push([p,q,r])
      }
      remaining.splice(i,1)
      break
    }
    requireValid(remaining.length < n, 'cannot triangulate outline')
  }
  return triangles
}

function perimeter(rooms, vertices) {
  const segments = new Map()
  const key = (a,b) => comparePoint(a,b) < 0 ? `${a}:${b}` : `${b}:${a}`
  for (const [i,room] of rooms.entries()) {
    for (let j=0; j<i; j++) {
      const other = rooms[j]
      requireValid(!room.sides.some(([a,b]) => contains(other.sides,a,false) || other.sides.some(([c,d]) => crosses(a,b,c,d))) &&
        !other.sides.some(([a]) => contains(room.sides,a,false)), 'overlapping or crossing rooms')
    }
    // Split both sides of a T junction at the very same registered corners.
    for (const [a,b] of room.sides) {
      const points = vertices.filter(p => between(a,b,p)).sort((p,q) => distance(a,p)-distance(a,q))
      for (let j=1; j<points.length; j++) {
        const start = points[j-1], end = points[j]
        const name = key(start,end)
        const existing = segments.get(name)
        if (existing) {
          requireValid(existing.start !== start && existing.zones.length === 1, 'overlapping rooms or ambiguous wall ownership')
          existing.zones.push(room.id)
        } else segments.set(name, {start, zones:[room.id]})
      }
    }
  }
  return {segments, key}
}

export function compileModel(data) {
  geometryOnly(data)
  requireValid((data.schema ?? 1) === 1, 'unsupported trace schema')
  requireValid((data.units ?? 'm') === 'm', 'dimension units must be m')
  const level = id(data.level)
  const floorZ = metric(data.floorZ ?? 0, 'floorZ', -1000)
  const project = projection(data)
  const ids = new Set()
  function unique(record) {
    geometryOnly(record)
    const name = id(record.id)
    requireValid(!ids.has(name), 'duplicate geometry ID')
    ids.add(name)
    return name
  }
  const traces = list(data.rooms,'rooms',1,128).map(room => ({
    id: unique(room), ring: list(room.outline_px,'outline',3,512).map(project), anchors: room.anchors ?? []
  })).sort(byId)
  const corners = list(traces.flatMap(room => room.ring), 'vertices', 3).sort(comparePoint)
  const vertices = []
  function snap(point) {
    const matching = vertices.filter(p => distance(point,p) <= SNAP+EPS)
    requireValid(matching.length <= 1, 'ambiguous wall endpoint')
    return matching[0]
  }
  for (const point of corners) if (!snap(point)) vertices.push(point)
  for (const room of traces) {
    room.ring = canonicalRing(room.ring.map(snap))
    room.sides = edges(room.ring)
  }
  const {segments, key} = perimeter(traces, vertices)
  const viewCenter_m = [0,1].map(axis => {
    const coords = vertices.map(p => p[axis])
    return round((Math.min(...coords)+Math.max(...coords))/2)
  })
  const center = ([x,y]) => [round(x-viewCenter_m[0]), round(y-viewCenter_m[1])]
  const anchors = []
  const rooms = traces.map(room => {
    for (const pin of list(room.anchors,'anchors')) {
      const name = unique(pin)
      const point = project(pin.xy_px)
      requireValid(pin.zone === undefined || pin.zone === room.id, 'orphan anchor zone')
      requireValid(contains(room.sides,point,true), 'anchor outside room')
      anchors.push({id:name, zone:room.id, xyz_m:[...center(point),metric(pin.z_m, 'anchor z')]})
    }
    return {id:room.id, outline_m:room.ring.map(center), triangles:triangulate(room.ring)}
  })
  const walls = list(data.walls,'walls',1).map(wall => {
    const name = unique(wall)
    const a = snap(project(wall.a_px)), b = snap(project(wall.b_px))
    requireValid(a && b && a !== b, 'wall needs two distinct perimeter endpoints within 5 mm')
    const segment = segments.get(key(a,b))
    requireValid(segment, 'wall must follow one perimeter segment; split at junctions')
    requireValid(!segment.claimed, 'ambiguous duplicate wall')
    segment.claimed = true
    return {id:name, a:center(a), b:center(b), zones:segment.zones,
      thickness:metric(wall.thickness,'wall thickness',0.0001), height:metric(wall.height,'wall height',0.0001)}
  }).sort(byId)
  for (const segment of segments.values()) requireValid(segment.claimed, 'incomplete wall perimeter')
  const wallById = new Map(walls.map(wall => [wall.id, wall]))
  const spans = new Map()
  const openings = list(data.openings ?? [],'openings').map(opening => {
    const name = unique(opening)
    const wall = wallById.get(opening.wall)
    requireValid(wall, 'opening references unknown wall')
    const {kind} = opening
    requireValid(kind === 'window' || kind === 'door', 'invalid opening kind')
    const offset = metric(opening.offset,'opening offset')
    const width = metric(opening.width,'opening width',0.0001)
    const sill = metric(opening.sill,'opening sill')
    const head = metric(opening.head,'opening head')
    const length = distance(wall.a,wall.b)
    requireValid(sill < head && head <= wall.height && offset+width <= length+EPS && (kind !== 'door' || sill === 0),
      'opening outside wall length or height')
    const intervals = spans.get(wall.id) ?? []
    for (const [start,end] of intervals) requireValid(offset >= end-EPS || offset+width <= start+EPS, 'overlapping openings')
    intervals.push([offset,offset+width])
    spans.set(wall.id,intervals)
    const point = d => wall.a.map((v,i) => round(v+(wall.b[i]-v)*d/length))
    return {id:name, wall:wall.id, kind, offset, width, sill, head, a:point(offset), b:point(offset+width)}
  }).sort(byId)
  const geometry = {schema:1, units:'m', level, floorZ, viewCenter_m, rooms, walls, openings, anchors:anchors.sort(byId)}
  const modelVersion = new Bun.CryptoHasher('sha256').update(JSON.stringify(geometry)).digest('hex')
  return {...geometry, modelVersion}
}

export function serializeModel(model) {
  return JSON.stringify(model,null,2) + '\n'
}

// Top-down, positive Y down, same coordinates as the standalone cutaway.
export function diagnosticOverlay(model) {
  const [w,h] = [0,1].map(axis => round(0.4+Math.max(...model.rooms.flatMap(r => r.outline_m.map(p => Math.abs(p[axis]))))))
  const line = ({id,a,b},color,width) => `<line x1="${a[0]}" y1="${a[1]}" x2="${b[0]}" y2="${b[1]}" stroke="${color}" stroke-width="${width}"><title>${id}</title></line>`
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${-w} ${-h} ${round(2*w)} ${round(2*h)}" role="img">`,
    `<title>${model.level} · cutaway in metres</title>`,
    ...model.rooms.map(r => `<polygon points="${r.outline_m.join(' ')}" fill="#eef4fd"><title>${r.id}</title></polygon>`),
    ...model.walls.map(wall => line(wall,'#3a506b',wall.thickness)),
    ...model.openings.map(o => line(o, o.kind === 'door' ? '#fff' : '#94c9ff',model.walls.find(wall => wall.id === o.wall).thickness)),
    ...model.anchors.map(({id,xyz_m:[x,y]}) => `<g transform="translate(${x} ${y})"><circle r="0.065" fill="#2755a2"/><text x="0.1" y="0.05" font-size="0.14">${id}</text></g>`),
    '</svg>', ''
  ].join('\n')
}
