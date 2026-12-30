// Read-only live projection for the private Home Space relay. Only a reviewed
// Janitor proposal has a separate, one-use confirmation path.
// The Space exposes the filtered Ventuno replica at /v1/snapshot and /v1/events.
// Hearth keeps its existing component/reducer boundary by translating that
// projection into the stable Hearth snapshot and entity-reported delta contract.

import {zones as geometry} from '../../house.js'
import {counter, eventNumber, readEvents} from './spaceEvents.js'
import {readMeter, seedMeterHistory, shellyChannels} from './shellyMeter.js'
import {readDnsHistory} from './dnsHistory.js'
import {decodeWeather} from './weather.js'
import {assertHomeGateway} from './gateway.js'
import {createJanitorGateway} from './janitorGateway.js'
import {
  BINDINGS_BY_ZONE,
  CAPABILITIES_BY_KIND,
  ZONE_IDS_BY_LEGACY_INDEX,
  ZONE_LEVEL_BY_ID
} from './ids.js'

const ZONE_ALIASES = [
  ['outside.solar', ['solar', 'pv', 'panneau', 'photovolta', 'soleil']],
  ['outside.garden', ['garden', 'jardin', 'yard', 'outdoor', 'exterieur']],
  ['outside.porch', ['porch', 'porche', 'veranda', 'terrasse', 'terrace', 'balcon', 'balcony']],
  ['ground.living', ['living', 'salon', 'sejour', 'lounge', 'familyroom']],
  ['ground.dining', ['dining', 'salleamanger', 'sallemanger', 'refectoire']],
  ['ground.kitchen', ['kitchen', 'cuisine']],
  ['ground.entrance', ['entrance', 'entree', 'hall', 'foyer', 'couloir', 'corridor']],
  ['upstairs.bathroom', ['bathroom', 'salledebain', 'sdb', 'toilet', 'toilettes', 'wc']],
  ['upstairs.ch3', ['bedroom', 'chambre', 'masterbedroom', 'chambreparentale']],
  ['upstairs.ch4', ['office', 'bureau', 'study', 'guestroom', 'chambreinvite']],
  ['basement.cave1', ['basement', 'cellar', 'cave', 'garage', 'soussol', 'laundry', 'buanderie']],
  ['basement.cave2', ['cave2', 'storage', 'stockage', 'atelier', 'workshop']],
  ['ground.ch1', ['ch1', 'piece1', 'room1']],
  ['ground.ch2', ['ch2', 'piece2', 'room2']]
]

const QUALITY_RANK = {ok: 0, stale: 1, missing: 2, error: 3}

function normalizeText(value) {
  return String(value ?? '').normalize('NFD').replace(/[\u0300-\u036f]/g, '')
    .toLowerCase().replace(/[^a-z0-9]+/g, '')
}

function zoneMatch(value) {
  const key = normalizeText(value)
  if (!key) return null
  for (const [zoneId] of ZONE_ALIASES) {
    if (normalizeText(zoneId) === key || normalizeText(zoneId.split('.')[1]) === key) return zoneId
  }
  for (const [zoneId, aliases] of ZONE_ALIASES) {
    if (aliases.some(alias => alias.length >= 3 && key.includes(alias))) return zoneId
  }
  return null
}

function text(value) {
  return typeof value === 'string' && value.length > 0
}

function signalFor(descriptor, observation) {
  const {target, kind, unit} = descriptor
  if (!observation) return Object.freeze({target, kind, unit, value:null, quality:'missing', observed_utc_ms:null, revision:null})
  const {value, quality, observed_utc_ms, revision} = observation
  const rgb = Array.isArray(value) && value.length === 3 && value.every(n => Number.isInteger(n) && n >= 0 && n <= 255)
  if (observation.device_id !== descriptor.device_id || !text(quality) ||
      !Number.isSafeInteger(observed_utc_ms) || observed_utc_ms < 0 ||
      !(value === null || typeof value === 'boolean' || Number.isInteger(value) || text(value) || rgb)) {
    throw new Error('Invalid Space observation')
  }
  counter(revision)
  if (rgb) Object.freeze(value)
  return Object.freeze({target, kind, unit, value, quality, observed_utc_ms, revision})
}

function qualityOf(signal) {
  switch (signal?.quality) {
    case 'confirmed':
    case 'estimated': return 'ok'
    case 'restored':
    case 'assumed':
    case 'stale': return 'stale'
    case 'unavailable': return 'error'
    default: return 'missing'
  }
}

function celsius(signal) {
  if (!Number.isFinite(signal?.value)) return null
  const degrees = signal.unit.includes('tenths') ? signal.value / 10 : signal.value
  return degrees >= -80 && degrees <= 100 ? degrees : null
}

function percent(signal) {
  return Number.isFinite(signal?.value) && signal.value >= 0 && signal.value <= 100 ? signal.value : null
}

function iso(ms, fallback) {
  return ms !== null && ms <= 8640000000000000 ? new Date(ms).toISOString() : fallback
}

// Only project reports Hearth can represent. All other readings, including
// switches, non-solar meters and incomplete reports, stay in the live view.
function reportFor(device, binding, fallback, meter) {
  const {kind, fields, capabilities} = binding
  const get = key => device.signals[fields.get(key)?.slot]
  let latest = null
  let quality = device.available ? 'ok' : 'error'
  function use(signal) {
    const next = qualityOf(signal)
    if (QUALITY_RANK[next] > QUALITY_RANK[quality]) quality = next
    if (signal?.observed_utc_ms != null && signal.observed_utc_ms > (latest ?? -1)) latest = signal.observed_utc_ms
    return signal
  }
  let value = null
  if (kind === 'light') {
    const power = get('power')
    const brightness = get('brightness')
    const off = power?.value === false
    const brightnessPct = off ? 0 : percent(use(brightness))
    if (typeof power?.value === 'boolean') use(power)
    if (brightnessPct !== null) value = {brightnessPct, on:brightnessPct > 0}
  } else if (kind === 'cover') {
    const percentOpen = percent(use(get('cover_position')))
    if (percentOpen !== null) value = {percentOpen}
  } else if (kind === 'sensor') {
    const temperature = get('temperature')
    const humidity = get('humidity')
    const temperatureC = celsius(temperature)
    const humidityPct = percent(humidity)
    if (temperatureC !== null) use(temperature)
    if (humidityPct !== null) use(humidity)
    if (temperatureC !== null || humidityPct !== null) value = {temperatureC, humidityPct}
  } else if (kind === 'climate') {
    const raw = use(get('climate_mode')).value
    const mode = raw === 'heating' ? 'heat' : raw === 'cooling' ? 'cool' : raw
    const targetC = celsius(use(get('target_temperature')))
    const measuredC = celsius(get('temperature'))
    const {min, max} = capabilities.targetC
    if (capabilities.modes.includes(mode) && targetC !== null && targetC >= min && targetC <= max) {
      value = {mode, targetC}
      if (measuredC !== null) {
        use(get('temperature'))
        value.measuredC = measuredC
      }
    }
  } else if (kind === 'solar' && meter) {
    // The generation pin follows the power timestamp, never a later Wh update.
    const power = use(get('power_flow'))
    if (meter.solarW !== null) value = {watts:meter.solarW}
    else if (quality === 'ok') quality = power.value === null ? 'missing' : 'stale'
  } else if (kind === 'solar') {
    const watts = use(get('power_draw') ?? get('power_flow')).value
    if (Number.isFinite(watts) && watts >= 0 && watts <= 1e9) {
      value = {watts}
      const energy = get('energy') ?? get('energy_returned')
      if (Number.isFinite(energy?.value) && energy.value >= 0 && energy.value <= 1e12) {
        use(energy)
        value.generatedWh = energy.value
      }
    }
  }
  if (value === null && quality === 'ok') quality = 'missing'
  if (quality === 'error' || quality === 'missing') value = null
  return {value, quality, observedAt:iso(latest, fallback)}
}

function capabilitiesFor(kind, fields) {
  const caps = CAPABILITIES_BY_KIND[kind]
  if (kind !== 'climate') return caps
  const target = fields.get('target_temperature')
  const scale = target.unit.includes('tenths') ? 10 : 1
  const min = Math.max(-40, (target.min ?? -40 * scale) / scale)
  const max = Math.min(80, (target.max ?? 80 * scale) / scale)
  const stepC = (target.step ?? 1) / scale
  if (min > max || stepC < 0.01 || stepC > 120) return null
  return {...caps, targetC:{min, max, stepC}}
}

function zoneReading(reported) {
  if (reported.value) return reported
  return {...reported, value:{temperatureC:null, humidityPct:null}}
}

// The house geometry is local. It remains navigable before the first
// snapshot and during a resync without inventing any board readings.
export function liveZones(nowIso) {
  const zones = {}
  for (const [legacyIndex, id] of ZONE_IDS_BY_LEGACY_INDEX.entries()) {
    const [displayName, , , x, y, z] = geometry[legacyIndex]
    zones[id] = {
      id, legacyIndex, displayName, levelId:ZONE_LEVEL_BY_ID[id], anchor:[x, y, z],
      reading:zoneReading({observedAt:nowIso, quality:'missing'})
    }
  }
  return zones
}

// Keep bindings stable until the next catalog, even on availability changes.
function floorplan(raw, catalog, devices, nowIso, latest, channels, meter) {
  const zones = liveZones(nowIso)
  const bindingsByZone = Object.fromEntries(ZONE_IDS_BY_LEGACY_INDEX.map(zoneId => [zoneId, {zoneId}]))
  const selected = new Map()
  for (const device of devices) {
    const {fields} = catalog.get(device.id)
    const area = zoneMatch(device.area)
    const name = zoneMatch(device.name)
    const zoneId = area ?? name
    function bind(kind, zone = zoneId) {
      const id = BINDINGS_BY_ZONE[zone]?.[kind + 'Id']
      if (!id) return
      const current = selected.get(id)?.device
      if (current && (current.available !== device.available ? current.available : current.id < device.id)) return
      const capabilities = capabilitiesFor(kind, fields)
      if (capabilities) selected.set(id, {id, kind, zoneId:zone, device, fields, capabilities})
    }
    // The descriptor identifies a dimmable lamp even when an OFF report
    // currently has no brightness sample. Power alone can be an appliance.
    if (fields.get('brightness')?.unit === 'percent') bind('light')
    if (fields.has('cover_position')) bind('cover')
    if (fields.has('climate_mode') && fields.has('target_temperature')) bind('climate')
    if (fields.has('temperature') || fields.has('humidity')) bind('sensor')
    if (channels ? devices[channels.solar.index] === device :
      (area === 'outside.solar' || name === 'outside.solar') && (fields.has('power_draw') || fields.has('power_flow'))) {
      bind('solar', 'outside.solar')
    }
  }

  const entities = {}
  for (const {id, kind, zoneId, device, fields, capabilities} of selected.values()) {
    const entry = catalog.get(device.id)
    const binding = {id, kind, zoneId, fields, capabilities}
    entry.bindings.push(binding)
    const reported = reportFor(device, binding, nowIso, meter)
    // This local display version advances only for a changed Hearth report.
    // Exact board revisions live on individual signals, never on a room.
    entities[id] = {id, kind, zoneId, capabilities, reported, revision:1}
    bindingsByZone[zoneId][kind + 'Id'] = id
    if (kind === 'sensor') zones[zoneId].reading = zoneReading(reported)
  }
  return {
    v:1, cursor:{epoch:raw.epoch, seq:0}, serverTime:iso(latest, nowIso),
    timeZone:'Europe/Paris', modelVersion:('ventuno-' + raw.epoch).slice(0, 128),
    zones, entities, bindingsByZone, energy:[], forecast:[], events:{}, tasks:{},
    notices:{
      'notice.live':{
        id:'notice.live', text:meter ? 'Ventuno live · Grid and solar mapped' :
          `Ventuno live · ${selected.size} mapped signals · ${new Set([...selected.values()].map(item => item.zoneId)).size}/${ZONE_IDS_BY_LEGACY_INDEX.length} rooms`,
        order:1, severity:'info', read:false
      }
    },
    suggestions:{}, scenes:{}, connected:true, writable:false
  }
}

function baseline(raw, now, gridChannel, janitor = false) {
  if (!text(raw?.epoch) || raw.epoch.length > 128 || !raw.epoch.trim() ||
      !Array.isArray(raw.areas) || !Array.isArray(raw.devices) ||
      !Array.isArray(raw.descriptors) || !Array.isArray(raw.observations)) {
    throw new Error('Invalid Space snapshot')
  }
  counter(raw.revision)
  const areas = new Map()
  for (const {id, name} of raw.areas) {
    if (!text(id) || !text(name) || areas.has(id)) throw new Error('Invalid Space area')
    areas.set(id, name)
  }
  const catalog = new Map()
  const devices = raw.devices.map(({id, name, area_id, available}, index) => {
    if (!text(id) || !text(name) || typeof available !== 'boolean' || catalog.has(id)) throw new Error('Invalid Space device')
    catalog.set(id, {index, fields:new Map(), bindings:[]})
    return {id, name, area:areas.get(area_id) ?? null, available, signals:[]}
  })
  const targets = new Map()
  for (const descriptor of raw.descriptors) {
    const {target, device_id, kind, unit} = descriptor
    const entry = catalog.get(device_id)
    if (!entry || !text(target) || !text(kind) || !text(unit) || targets.has(target)) throw new Error('Invalid Space descriptor')
    const signals = devices[entry.index].signals
    const field = {...descriptor, slot:signals.length}
    targets.set(target, field)
    if (!entry.fields.has(kind)) entry.fields.set(kind, field)
    signals.push(signalFor(field, null))
  }
  let latest = null
  for (const observation of raw.observations) {
    const field = targets.get(observation.target)
    if (!field) throw new Error('Unknown Space target')
    const signal = signalFor(field, observation)
    const entry = catalog.get(field.device_id)
    const signals = devices[entry.index].signals
    if (signals[field.slot].observed_utc_ms !== null) throw new Error('Duplicate Space observation')
    signals[field.slot] = signal
    if (signal.observed_utc_ms > (latest ?? -1)) latest = signal.observed_utc_ms
  }
  for (const device of devices) {
    Object.freeze(device.signals)
    Object.freeze(device)
  }
  const date = now()
  const channels = shellyChannels(raw, devices, gridChannel)
  const meter = channels && readMeter(channels, devices, date.getTime())
  const view = Object.freeze({revision:raw.revision, devices:Object.freeze(devices), activity:Object.freeze([]), meter, janitor})
  const snapshot = floorplan(raw, catalog, devices, date.toISOString(), latest, channels, meter)
  return {catalog, targets, view, snapshot, channels}
}

export function mapLiveSnapshot(raw, {now = () => new Date(), gridChannel = null} = {}) {
  return baseline(raw, now, gridChannel).snapshot
}

const ACTIVITY_LIMIT = 60

function sameValue(a, b) {
  if (a === b) return true
  if (!a || !b) return false
  for (const key in a) if (a[key] !== b[key]) return false
  for (const key in b) if (!(key in a)) return false
  return true
}

function applyChanges(state, body, date, onDelta, signal) {
  if (!Array.isArray(body.changes) || !body.changes.length) throw new Error('Invalid Space changes')
  const {view, catalog, targets} = state
  const devices = view.devices.slice()
  const touched = new Set()
  const activity = []
  const at = date.getTime()
  // Stage the entire event before publishing anything. A foreign target in
  // the last change invalidates the first change as well.
  for (const [i, change] of body.changes.entries()) {
    const entry = catalog.get(change.device_id)
    if (!entry) throw new Error('Unknown Space device')
    const {index} = entry
    if (!touched.has(entry)) {
      devices[index] = {...devices[index]}
      touched.add(entry)
    }
    const device = devices[index]
    let update
    if (change.type === 'availability' && typeof change.available === 'boolean') {
      device.available = change.available
      update = {available:change.available}
    } else if (change.type === 'observation') {
      const field = targets.get(change.target)
      if (!field) throw new Error('Unknown Space target')
      update = signalFor(field, change)
      if (device.signals === view.devices[index].signals) device.signals = device.signals.slice()
      device.signals[field.slot] = update
    } else {
      throw new Error('Invalid Space change')
    }
    if (body.changes.length - i <= ACTIVITY_LIMIT) {
      activity.push(Object.freeze({id:`${body.event_id}-${i}`, name:device.name, at, ...update}))
    }
  }
  activity.reverse()
  for (const item of view.activity) {
    if (activity.length === ACTIVITY_LIMIT) break
    activity.push(item)
  }
  publish(state, devices, touched, body.revision, activity, date, onDelta, signal)
}

function publish(state, devices, touched, revision, activity, date, onDelta, signal) {
  const {snapshot, channels, catalog, view} = state
  let meter = view.meter
  if (channels) {
    const solar = catalog.get(devices[channels.solar.index].id)
    const grid = catalog.get(devices[channels.grid.index].id)
    if (touched.has(solar) || touched.has(grid) || date.getTime() > meter.validUntil) {
      meter = readMeter(channels, devices, date.getTime(), meter)
      if (meter.solarW !== view.meter.solarW) touched.add(solar)
    }
  }
  const nowIso = date.toISOString()
  let entities = snapshot.entities
  let zones = snapshot.zones
  let seq = snapshot.cursor.seq
  for (const {index, bindings} of touched) {
    const device = devices[index]
    Object.freeze(device.signals)
    Object.freeze(device)
    for (const binding of bindings) {
      const {id, kind, zoneId} = binding
      const before = entities[id]
      const reported = reportFor(device, binding, before.reported.observedAt, meter)
      const {value, quality, observedAt} = reported
      if (quality === before.reported.quality && observedAt === before.reported.observedAt &&
          sameValue(value, before.reported.value)) continue
      const revision = before.revision + 1
      if (entities === snapshot.entities) entities = {...entities}
      entities[id] = {...before, reported, revision}
      if (kind === 'sensor') {
        if (zones === snapshot.zones) zones = {...zones}
        zones[zoneId] = {...zones[zoneId], reading:zoneReading(reported)}
      }
      seq++
      onDelta?.({
        v:1, epoch:snapshot.cursor.epoch, seq, kind:'entity.reported', id, revision, at:nowIso,
        payload:{...value, quality, observedAt}
      })
      if (signal.aborted) return
    }
  }
  if (entities !== snapshot.entities) {
    state.snapshot = {...snapshot, entities, zones, serverTime:nowIso, cursor:{...snapshot.cursor, seq}}
  }
  state.view = Object.freeze({...view, revision, devices:Object.freeze(devices), activity:Object.freeze(activity), meter})
}

const OPEN_TIMEOUT_MS = 30_000
const DNS_UNAVAILABLE = Object.freeze({status:'unavailable'})

export function createSpaceGateway({
  fetch: fetchImpl = globalThis.fetch?.bind(globalThis),
  now = () => new Date()
} = {}) {
  if (typeof fetchImpl !== 'function') throw new TypeError('Space gateway requires fetch')
  let current = null
  const currentTime = () => now().getTime()
  const janitor = createJanitorGateway(request, () => current, currentTime)

  async function request(path, signal, accept = 'application/json', scope, body) {
    const stream = current
    const headers = {Accept:accept, ...scope}
    if (path === '/v1/events') headers['X-Home-Weather'] = '1'
    const init = {
      credentials:'same-origin', mode:'same-origin', redirect:'error', cache:'no-store',
      headers, signal
    }
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json'
      init.method = 'POST'
      init.body = JSON.stringify(body)
    }
    const response = await fetchImpl(path, init)
    const expected = path === '/v1/janitor/confirm' ? 202 : 200
    if (signal.aborted || response.status !== expected || !response.body ||
        response.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== accept) {
      void response.body?.cancel().catch(() => {})
      signal.throwIfAborted()
      if (response.status === 401 && stream === current && stream?.state && !stream.controller.signal.aborted) {
        const notify = stream.onGap
        stream.denied = true
        stream.state = null
        stream.close()
        notify?.('auth')
      }
      const error = new Error('Space response unavailable')
      error.status = response.status
      throw error
    }
    return response
  }

  async function probe() {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), OPEN_TIMEOUT_MS)
    try {
      await janitor.refreshSession(controller.signal)
      return 'live'
    } catch (error) {
      return error.status === 401 || error.status === 403 ? 'auth' : 'unavailable'
    } finally {
      clearTimeout(timer)
    }
  }

  // This optional read must never hold up the snapshot or advance the SSE
  // watermark. Merge into the latest view, not the one the poll started with.
  function publishDns(stream, dns) {
    const {state} = stream
    state.view = Object.freeze({...state.view, dns})
    stream.onView?.(state.view, 'history')
  }

  async function refreshDns(stream) {
    const controller = new AbortController()
    const timeout = setTimeout(() => {
      controller.abort()
      publishDns(stream, DNS_UNAVAILABLE)
    }, 10_000)
    function cancel() {
      clearTimeout(timeout)
      controller.abort()
    }
    stream.cancelDns = cancel
    let dns
    try {
      dns = await readDnsHistory(now().getTime(), controller.signal, path => request(path, controller.signal,
        'application/json', {'X-Home-DNS-History':stream.dnsScope}))
    } catch (error) {
      if (controller.signal.aborted) return
      if (error?.status === 403 || error?.status === 409) {
        // A scope refusal requires a fresh snapshot grant, not more polls.
        clearInterval(stream.dnsTimer)
        stream.dnsScope = null
      }
      dns = DNS_UNAVAILABLE
    } finally {
      clearTimeout(timeout)
      if (stream.cancelDns === cancel) stream.cancelDns = null
    }
    if (!controller.signal.aborted) publishDns(stream, dns)
  }

  async function snapshot(signal) {
    current?.close()
    const controller = new AbortController()
    const stream = {controller, close}
    current = stream
    function close() {
      if (controller.signal.aborted) return
      signal?.removeEventListener('abort', close)
      janitor.reset()
      clearInterval(stream.dnsTimer)
      stream.cancelDns?.()
      stream.onView = stream.onGap = null
      const view = stream.state?.view
      if (view?.dns || view?.janitor) stream.state.view = Object.freeze({...view, dns:null, janitor:false})
      void stream.reader?.cancel().catch(() => {})
      stream.reader = null
      controller.abort()
    }
    signal?.addEventListener('abort', close, {once:true})
    const timer = setTimeout(close, OPEN_TIMEOUT_MS)
    try {
      signal?.throwIfAborted()
      // Start the subscription first. Leave bytes in Fetch's backpressured
      // stream until the atomic snapshot watermark and callbacks are ready.
      const events = await request('/v1/events', controller.signal, 'text/event-stream')
      stream.reader = events.body.getReader()
      controller.signal.throwIfAborted()
      const response = await request('/v1/snapshot', controller.signal)
      stream.last = eventNumber(response.headers.get('x-home-event-id'))
      const raw = await response.json()
      controller.signal.throwIfAborted()
      const state = baseline(raw, now, response.headers.get('x-home-shelly-grid-channel'),
        response.headers.get('x-home-janitor') === '1')
      const epoch = response.headers.get('x-home-meter-history')
      if (epoch && state.channels) {
        if (epoch !== raw.epoch) throw new Error('Unexpected meter history scope')
        const meter = await seedMeterHistory(state.channels, state.view, now().getTime(),
          path => request(path, controller.signal, 'application/json', {'X-Home-Meter-History':epoch}))
        controller.signal.throwIfAborted()
        state.view = Object.freeze({...state.view, meter})
      }
      stream.state = state
      stream.contact = currentTime()
      const scope = response.headers.get('x-home-dns-history')
      if (scope === raw.epoch) {
        stream.dnsScope = scope
        publishDns(stream, Object.freeze({status:'loading'}))
        void refreshDns(stream)
      } else if (scope !== null) {
        publishDns(stream, DNS_UNAVAILABLE)
      }
      return stream.state.snapshot
    } catch (error) {
      close()
      throw error
    } finally {
      clearTimeout(timer)
    }
  }

  function subscribe(after, onDelta, onGap, onView, onWeather) {
    const stream = current
    const cursor = stream?.state?.snapshot.cursor
    if (!cursor || stream.subscribed || stream.controller.signal.aborted ||
        after?.epoch !== cursor.epoch || after.seq !== cursor.seq) {
      if (stream && !stream.subscribed) stream.close()
      onGap?.(stream?.denied ? 'auth' : 'offline')
      return () => {}
    }
    stream.subscribed = true
    stream.onGap = onGap
    const {reader, controller, state, close} = stream
    const {signal} = controller
    if (stream.dnsScope) {
      stream.onView = onView
      stream.dnsTimer = setInterval(() => void refreshDns(stream), 60_000)
    }
    function receive(message) {
      if (!message) {
        // A transport keepalive ages observations but cannot refresh them.
        const {view} = state
        const date = now()
        stream.contact = date.getTime()
        if (view.meter && stream.contact > view.meter.validUntil) {
          publish(state, view.devices, new Set(), view.revision, view.activity, date, onDelta, signal)
        }
        onView?.(state.view)
        return
      }
      if (message.weather !== undefined) {
        const weather = decodeWeather(message.weather, now().getTime())
        if (weather) onWeather?.(weather)
        return
      }
      const {number, body} = message
      if (number <= stream.last) return
      if (body.type === 'resync') return 'resync'
      if (number !== stream.last + 1n || body.epoch !== cursor.epoch) return 'offline'
      counter(body.revision)
      stream.last = number
      if (body.type === 'command_result' && text(body.command_id) && text(body.status)) return
      if (body.type !== 'delta') return 'offline'
      janitor.changes(body.changes)
      const date = now()
      stream.contact = date.getTime()
      applyChanges(state, body, date, onDelta, signal)
      if (!signal.aborted) onView?.(state.view)
    }
    async function run() {
      let reason
      try {
        reason = await readEvents(reader, signal, receive)
      } catch {
        reason = 'offline'
      }
      if (signal.aborted) return
      close()
      onGap?.(reason)
    }
    void run()
    return close
  }

  return assertHomeGateway({
    kind:'live', probe, snapshot, subscribe, ...janitor.methods,
    async submit() {
      throw new Error('Remote control is read-only in this Space preview')
    },
    async status() {
      throw new Error('Remote control is read-only in this Space preview')
    },
    getSnapshotSync:() => current?.state?.snapshot ?? null,
    getLiveView:() => current?.state?.view ?? null,
    currentTime
  })
}
