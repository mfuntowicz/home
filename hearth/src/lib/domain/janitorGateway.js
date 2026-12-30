import {isRecord} from './contracts.js'

const VIEWS = ['overview', 'lights', 'climate', 'network']
const CLIMATE_MODES = ['off', 'heat', 'cool', 'auto', 'dry', 'fan']
const STATUSES = ['accepted', 'submitted', 'confirmed', 'assumed', 'unknown', 'failed', 'rejected', 'expired', 'conflict']
const LINE_LIMIT = 16 * 1024
const encoder = new TextEncoder()

function invalid() {
  throw new Error('Invalid Janitor response')
}

function unsent() {
  throw Object.assign(new Error('Review unavailable'), {code:'JANITOR_UNSENT'})
}

// Only the proposal object and session feature list can be nested. Count keys
// outside strings too: JSON.parse otherwise silently accepts duplicate keys.
function parseRecord(text) {
  let fields = 0, depth = 0, quoted = false
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (c === '"') quoted = !quoted
    else if (quoted) {
      if (c === '\\') i++
    } else if (c === ':') fields++
    else if (c === '{' || c === '[') {
      if (++depth > 2) invalid()
    } else if (c === '}' || c === ']') depth--
  }
  let record
  try {
    record = JSON.parse(text)
  } catch {
    invalid()
  }
  if (!isRecord(record) || fields !== Object.keys(record).length +
      (isRecord(record.proposal) ? Object.keys(record.proposal).length : 0)) invalid()
  return record
}

// Bound even an unterminated record before decoding. A transport read can span
// many lines or end in the middle of a code point. Never publish a partial line.
async function readBody(response, signal, onRecord) {
  const decoder = new TextDecoder('utf-8', {fatal:true, ignoreBOM:true})
  const reader = response.body.getReader()
  const cancel = () => { void reader.cancel().catch(() => {}) }
  signal.addEventListener('abort', cancel, {once:true})
  let line = '', size = 0, total = 0, ended = false
  try {
    signal.throwIfAborted()
    while (true) {
      const {value, done} = await reader.read()
      signal.throwIfAborted()
      if (done) break
      total += value.byteLength
      if (total > 64 * 1024) invalid()
      for (let start = 0; start < value.length;) {
        const lf = onRecord ? value.indexOf(10, start) : -1
        const end = lf < 0 ? value.length : lf
        size += end - start
        if (size > LINE_LIMIT) invalid()
        line += decoder.decode(value.subarray(start, end), {stream:lf < 0})
        if (lf < 0) break
        onRecord(parseRecord(line))
        signal.throwIfAborted()
        line = ''
        size = 0
        start = lf + 1
      }
    }
    ended = true
    if (!onRecord) return parseRecord(line + decoder.decode())
    if (size) invalid()
  } finally {
    signal.removeEventListener('abort', cancel)
    if (!ended) cancel()
    reader.releaseLock()
  }
}

async function readAnswer(response, signal, onDelta) {
  const result = {}
  let done = false, chunks = 0, bytes = 0
  await readBody(response, signal, record => {
    const fields = Object.keys(record).length
    if (done) invalid()
    if (record.type === 'done') {
      if (record.view !== undefined) {
        if (!VIEWS.includes(record.view)) invalid()
        result.view = record.view
      }
      if (fields !== (result.view ? 2 : 1)) invalid()
      done = true
    } else if (record.type === 'error') {
      throw new Error('Janitor could not complete the request')
    } else if (result.proposal || fields !== 2) {
      invalid()
    } else if (record.type === 'proposal' && isRecord(record.proposal)) {
      result.proposal = Object.freeze(record.proposal)
    } else if (record.type === 'delta') {
      const {text} = record
      if (typeof text !== 'string' || !text || /[\ud800-\udfff]/u.test(text)) invalid()
      bytes += encoder.encode(text).length
      if (++chunks > 256 || bytes > 8192) invalid()
      onDelta(text)
    } else invalid()
  })
  if (!done) invalid()
  return result
}

function commandId(id) {
  return typeof id === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(id)
}

async function receipt(response, signal, id) {
  const result = await readBody(response, signal)
  if (Object.keys(result).length !== 2 || result.command_id !== id || !STATUSES.includes(result.status)) invalid()
  return result
}

function lightCompanion({kind, unit}) {
  return kind === 'brightness' && unit === 'percent' ||
    kind === 'color_temperature' && unit === 'mired' || kind === 'rgb' && unit === 'rgb'
}

function permitted(field, value) {
  const {kind, unit, min, max, step} = field
  if (field.access !== 'read_write') return false
  switch (kind) {
    case 'power':
      return unit === 'boolean' && typeof value === 'boolean'
    case 'climate_mode':
      return unit === 'symbol' && CLIMATE_MODES.includes(value) && Array.isArray(field.enum_values) && field.enum_values.includes(value)
    case 'brightness':
      if (unit !== 'percent' || value < 0 || value > 100) return false
      break
    case 'color_temperature':
      if (unit !== 'mired' || value < 153 || value > 500) return false
      break
    case 'target_temperature':
      if (unit !== 'tenths_c' || value < 50 || value > 350 || value % 5 !== 0) return false
      break
    default: return false
  }
  return Number.isSafeInteger(value) && (min == null || Number.isSafeInteger(min) && value >= min) &&
    (max == null || Number.isSafeInteger(max) && value <= max) &&
    (step == null || Number.isSafeInteger(step) && step > 0 && (value - (min ?? 0)) % step === 0)
}

function validReview(state, proposal, now) {
  const field = state.targets.get(proposal.target)
  if (!field || Object.keys(proposal).length !== 10 || !commandId(proposal.command_id) ||
      proposal.expected_epoch !== state.snapshot.cursor.epoch || !Number.isSafeInteger(proposal.expires_utc_ms) ||
      !(proposal.expires_utc_ms > now && proposal.expires_utc_ms <= now + 30_000)) return false
  const {index} = state.catalog.get(field.device_id)
  const device = state.view.devices[index]
  const reading = device.signals[field.slot]
  return device.available && proposal.name === device.name && proposal.kind === field.kind && proposal.unit === field.unit &&
    reading.quality === 'confirmed' && reading.revision === proposal.expected_revision && reading.value === proposal.old_value &&
    (field.kind !== 'power' || device.signals.some(lightCompanion)) &&
    permitted(field, reading.value) && permitted(field, proposal.value)
}

export function createJanitorGateway(request, current, now) {
  let session, review

  function invalidateReview() {
    const previous = review
    review = null
    previous?.controller.abort()
  }

  function reset() {
    session = null
    invalidateReview()
  }

  async function refreshSession(signal) {
    reset()
    const response = await request('/v1/session', signal)
    const {features} = await readBody(response, signal)
    signal.throwIfAborted()
    if (!Array.isArray(features) || !features.some(f => f === 'remote_view' || f === 'remote_control')) invalid()
    const csrf = response.headers.get('x-csrf-token')
    session = {control:features.includes('remote_control'), csrf:csrf && !/[,\s]/.test(csrf) ? csrf : null}
  }

  async function post(owner, path, signal, accept, body) {
    try {
      return await request(path, signal, accept, {'X-CSRF-Token':owner.csrf}, body)
    } catch (error) {
      // Refresh a possibly stale token on the next question. A refusal of
      // this POST says nothing about a newer review or another session.
      if (error?.status === 403) owner.stale = true
      throw error
    }
  }

  function changes(items) {
    if (!review) return
    const {target} = review.proposal
    const field = current().state.targets.get(target)
    if (items.some(item => item.target === target || item.device_id === field.device_id && item.available === false)) {
      invalidateReview()
    }
  }

  function liveStream() {
    const stream = current()
    if (!stream?.subscribed || stream.controller.signal.aborted || !stream.state?.view.janitor || now() - stream.contact >= 45_000) {
      invalidateReview()
      return null
    }
    return stream
  }

  function live() {
    const stream = liveStream()
    if (!stream) throw new Error('Janitor unavailable')
    return stream
  }

  async function askJanitor(input, onDelta, signal) {
    const stream = live()
    if (stream.asking) throw new Error('Janitor busy')
    invalidateReview()
    const {question, view} = input
    if (Object.keys(input).length !== 2 || !VIEWS.includes(view) || typeof question !== 'string' ||
        /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\ud800-\udfff]/u.test(question) ||
        !/^(?!\/).{1,400}$/su.test(question.trim())) throw new Error('Invalid Janitor question')
    const abort = AbortSignal.any([signal, stream.controller.signal, AbortSignal.timeout(120_000)])
    abort.throwIfAborted()
    stream.asking = true
    try {
      if (!session?.csrf || session.stale) await refreshSession(abort)
      abort.throwIfAborted()
      const owner = session
      if (!owner?.csrf) throw new Error('Janitor unavailable')
      const response = await post(owner, '/v1/janitor', abort, 'application/x-ndjson', {question:question.trim(), view})
      const result = await readAnswer(response, abort, onDelta)
      abort.throwIfAborted()
      if (live() !== stream || session !== owner) invalid()
      if (result.proposal) {
        if (!owner.control || !validReview(stream.state, result.proposal, now())) invalid()
        review = {proposal:result.proposal, controller:new AbortController()}
        result.reviewSignal = review.controller.signal
      }
      return result
    } finally {
      stream.asking = false
    }
  }

  async function confirmJanitor(command_id, signal) {
    const stream = liveStream()
    if (!stream || !session?.control || !review || review.proposal.command_id !== command_id) unsent()
    // Consume before any await. Even an ambiguous transport failure is never replayed.
    const {proposal} = review
    review = null
    const abort = AbortSignal.any([signal, stream.controller.signal, AbortSignal.timeout(10_000)])
    if (abort.aborted || !validReview(stream.state, proposal, now())) unsent()
    const response = await post(session, '/v1/janitor/confirm', abort, 'application/json', {command_id})
    return receipt(response, abort, command_id)
  }

  // A submitted ID remains queryable across a resync, independent of whether
  // the replacement stream still advertises Janitor. Space scopes this GET.
  async function janitorStatus(command_id, signal) {
    if (!commandId(command_id)) invalid()
    const abort = AbortSignal.any([signal, AbortSignal.timeout(10_000)])
    abort.throwIfAborted()
    const response = await request(`/v1/commands/${command_id}`, abort)
    return receipt(response, abort, command_id)
  }

  return {refreshSession, reset, changes, methods:{askJanitor, confirmJanitor, janitorStatus}}
}
