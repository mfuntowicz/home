// An explicit installation setting selects one of the two CTs. Never infer
// the wiring from the sign, amount of energy, or catalog order.
export function shellyChannels(raw, devices, gridChannel) {
  if (gridChannel !== '0' && gridChannel !== '1') return null
  const pair = []
  for (const [index, device] of raw.devices.entries()) {
    const match = /^Shelly Pro EM channel ([01])$/.exec(device.name)
    if (!match) continue
    const channel = match[1]
    if (pair[channel] || !device.instance_id) return null
    const fields = new Map()
    for (const [slot, signal] of devices[index].signals.entries()) {
      if (fields.has(signal.kind)) return null
      fields.set(signal.kind, slot)
    }
    const power = fields.get('power_flow')
    if (devices[index].signals[power]?.unit !== 'W') return null
    pair[channel] = {index, power, forward:fields.get('energy'), returned:fields.get('energy_returned')}
  }
  if (!pair[0] || !pair[1] || raw.devices[pair[0].index].instance_id !== raw.devices[pair[1].index].instance_id) return null
  return {grid:pair[gridChannel], solar:pair[1 - Number(gridChannel)]}
}

const MINUTE = 60_000
const DAY = 24 * 60 * MINUTE
const POWER_MAX_AGE = 60_000
const ENERGY_MAX_AGE = 300_000
const EMPTY_SAMPLES = Object.freeze([])

function appendSample(samples, at, importWh, solarWh, exportWh) {
  const last = samples.at(-1)
  if (last && last.at >= at) return samples
  // Keep the first poll per UTC minute, one point before the window for
  // clipping, and the newest poll for the in-progress interval.
  let start = 0
  while (samples[start + 1]?.at <= at - DAY || samples[start]?.at < at - DAY - 2 * MINUTE) start++
  const tail = samples.length > 1 && Math.floor(samples.at(-2).at / MINUTE) === Math.floor(last.at / MINUTE)
  const next = samples.slice(start, tail ? -1 : undefined)
  next.push(Object.freeze({at, importWh, solarWh, exportWh}))
  return Object.freeze(next)
}

export async function seedMeterHistory({grid, solar}, {meter, devices}, now, request) {
  const fields = [devices[grid.index].signals[grid.forward], devices[solar.index].signals[solar.forward],
    devices[grid.index].signals[grid.returned]]
  if (fields.some(field => field?.unit !== 'Wh')) throw new Error('Invalid meter history binding')
  const start = Math.max(0, now - DAY - 2 * MINUTE)
  // Exclude polls newer than the subscribed snapshot. SSE will deliver those.
  const end = Math.max(start, Math.min(now, ...fields.map(field => field.observed_utc_ms ?? now)))
  const pages = await Promise.all(fields.map(async ({target}) => {
    const query = new URLSearchParams({capability:target, start_utc_ms:String(start), end_utc_ms:String(end), resolution:'raw'})
    const response = await request('/v1/history?' + query)
    const page = await response.json()
    if (page?.capability !== target || page.resolution !== 'raw' || page.cursor !== null ||
        !Array.isArray(page.rows) || page.rows.length > 1443) throw new Error('Invalid meter history')
    let previous = start - 1
    for (const row of page.rows) {
      if (!Number.isSafeInteger(row?.ts_utc_ms) || row.ts_utc_ms <= previous || row.ts_utc_ms > end ||
          row.quality !== 'confirmed' || !Number.isSafeInteger(row.value) || row.value < 0 || row.value > 1e12) {
        throw new Error('Invalid meter history row')
      }
      previous = row.ts_utc_ms
    }
    return page.rows
  }))
  const samples = []
  // All three requests end at the same snapshot poll. A minute can roll
  // over while they are in flight, expiring a prefix of one response.
  const count = Math.min(...pages.map(page => page.length))
  for (let i = -count; i < 0; i++) {
    const mains = pages[0].at(i)
    const solar = pages[1].at(i)
    const returned = pages[2].at(i)
    const at = mains.ts_utc_ms
    if (solar.ts_utc_ms !== at || returned.ts_utc_ms !== at) throw new Error('Inconsistent meter history')
    samples.push(Object.freeze({at, importWh:mains.value, solarWh:solar.value, exportWh:returned.value}))
  }
  const live = meter.samples[0]
  const series = live ? appendSample(samples, live.at, live.importWh, live.solarWh, live.exportWh) : samples
  return Object.freeze({...meter, samples:Object.freeze(series)})
}

export function readMeter({grid, solar}, devices, now, previous) {
  let validUntil = Infinity
  function value(channel, slot, power = false) {
    const device = devices[channel.index]
    const signal = device.signals[slot]
    if (!device.available || signal?.quality !== 'confirmed' || !Number.isSafeInteger(signal.value)) return null
    if (power ? Math.abs(signal.value) > 100_000 : signal.unit !== 'Wh' || signal.value < 0 || signal.value > 1e12) return null
    const expires = signal.observed_utc_ms + (power ? POWER_MAX_AGE : ENERGY_MAX_AGE)
    if (now > expires || signal.observed_utc_ms > now + POWER_MAX_AGE) return null
    validUntil = Math.min(validUntil, expires)
    return signal.value
  }
  const gridW = value(grid, grid.power, true)
  const pv = value(solar, solar.power, true)
  const solarW = pv === null ? null : Math.max(0, pv)
  const importW = gridW === null ? null : Math.max(0, gridW)
  const exportW = gridW === null ? null : Math.max(0, -gridW)
  const gridAt = devices[grid.index].signals[grid.power].observed_utc_ms
  const solarAt = devices[solar.index].signals[solar.power].observed_utc_ms
  let loadW = null
  let consumptionW = null
  let samples = previous?.samples ?? EMPTY_SAMPLES
  // Shelly stamps both clamps once per poll. The relay can split that poll
  // across events. Never add a mains reading to a previous solar reading.
  if (gridW !== null && solarW !== null && gridAt === solarAt) {
    // The energy panel shows gross consumption. The house header shows
    // net load, which also accounts for power sent back to the grid.
    consumptionW = solarW + importW
    if (gridW + solarW >= 0) loadW = gridW + solarW
  }
  // These are independent cumulative registers, not interval consumption.
  const importWh = value(grid, grid.forward)
  const exportWh = value(grid, grid.returned)
  const solarWh = value(solar, solar.forward)
  if (importWh !== null && solarWh !== null && exportWh !== null) {
    const mains = devices[grid.index].signals
    const at = mains[grid.forward].observed_utc_ms
    if (at === mains[grid.returned].observed_utc_ms && at === devices[solar.index].signals[solar.forward].observed_utc_ms) {
      samples = appendSample(samples, at, importWh, solarWh, exportWh)
    }
  }
  return Object.freeze({gridW, importW, solarW, exportW, consumptionW, loadW, importWh, solarWh, exportWh, samples, validUntil})
}
