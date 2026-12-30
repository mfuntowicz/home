// The relay uses signed 64-bit counters, serialized as canonical decimal strings.
const MAX_COUNTER = 9223372036854775807n

export function counter(value) {
  if (typeof value !== 'string' || !/^(0|[1-9]\d{0,18})$/.test(value)) throw new Error('Invalid Space counter')
  const number = BigInt(value)
  if (number > MAX_COUNTER) throw new Error('Invalid Space counter')
  return number
}

export function eventNumber(id) {
  if (!id?.startsWith('evt-') || id === 'evt-0') throw new Error('Invalid Space event ID')
  return counter(id.slice(4))
}

function parseFrame(block) {
  let id, event, keepalive = false, malformed = false
  const data = []
  for (const line of block.split(/\r?\n/)) {
    if (line === ': keep-alive') keepalive = true
    if (!line || line.startsWith(':')) continue
    const colon = line.indexOf(':')
    if (colon < 1) {
      malformed = true
      continue
    }
    const field = line.slice(0, colon)
    const value = line.slice(colon + (line[colon + 1] === ' ' ? 2 : 1))
    if (field === 'id' && id === undefined) id = value
    else if (field === 'event' && event === undefined) event = value
    else if (field === 'data') data.push(value)
    else malformed = true
  }
  if (event === 'weather') {
    if (malformed || id !== undefined || data.length !== 1) return
    return {weather:data[0]}
  }
  if (malformed) throw new Error('Invalid Space event field')
  // Only heartbeat comments count as contact; ': open' just flushes headers.
  if (id === undefined && event === undefined && !data.length) return keepalive ? null : undefined
  const number = eventNumber(id)
  const body = JSON.parse(data.join('\n'))
  if (body.event_id !== id || !event || body.type !== event) throw new Error('Inconsistent Space event')
  return {number, body}
}

// One 256 KiB board frame plus room for SSE/JSON encoding. Bound the partial
// frame in bytes, independent of how Fetch splits or coalesces UTF-8 chunks.
const MAX_FRAME = 512 * 1024

export async function readEvents(reader, signal, receive) {
  const decoder = new TextDecoder('utf-8', {fatal: true})
  let partial = '', size = 0, lineSize = 0, previous
  while (!signal.aborted) {
    const {value, done} = await reader.read()
    if (done || signal.aborted) break
    let start = 0
    for (let i = 0; i < value.length; i++) {
      if (++size > MAX_FRAME) throw new Error('Oversized Space event')
      const byte = value[i]
      if (byte === 10) {
        if (lineSize === 0 || (lineSize === 1 && previous === 13)) {
          if (size > lineSize + 1) {
            const frame = partial + decoder.decode(value.subarray(start, i + 1))
            const message = parseFrame(frame)
            if (message !== undefined) {
              const reason = receive(message)
              if (reason || signal.aborted) return reason
            }
          }
          partial = ''
          size = 0
          start = i + 1
        }
        lineSize = 0
      } else {
        lineSize++
      }
      previous = byte
    }
    if (start < value.length) partial += decoder.decode(value.subarray(start), {stream: true})
  }
  return 'offline'
}
