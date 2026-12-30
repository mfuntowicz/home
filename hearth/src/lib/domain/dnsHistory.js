import {dnsStart} from './dnsWindow.js'

const MAX_BYTES = 128 * 1024
const CAPABILITY = 'dns.queries'

async function readPage(response, signal) {
  // Bound the decoded body as well as the row count, including chunked replies.
  const decoder = new TextDecoder('utf-8',{fatal:true})
  let text = '', size = 0
  await response.body.pipeTo(new WritableStream({
    write(chunk) {
      size += chunk.byteLength
      if (size > MAX_BYTES) throw new Error('Oversized DNS history')
      text += decoder.decode(chunk,{stream:true})
    }
  }), {signal})
  text += decoder.decode()
  // There are exactly four keys and no colons in any allowed string. JSON.parse
  // alone would silently accept a second rows or capability field.
  if (text.split(':').length !== 5) throw new Error('Invalid DNS history fields')
  return JSON.parse(text)
}

function count(value) {
  return Number.isSafeInteger(value) && value >= 0
}

export async function readDnsHistory(now, signal, request) {
  const start = dnsStart(now)
  const query = new URLSearchParams({capability:CAPABILITY, start_utc_ms:String(start), end_utc_ms:String(now), resolution:'1m'})
  const page = await readPage(await request('/v1/history?' + query), signal)
  if (page?.capability !== CAPABILITY || page.resolution !== '1m' || page.cursor !== null ||
      !Array.isArray(page.rows) || page.rows.length > 1441) throw new Error('Invalid DNS history')
  let previous = start - 1, total = 0
  for (const row of page.rows) {
    if (!Array.isArray(row) || row.length !== 4) throw new Error('Invalid DNS history row')
    const [at, queries, served, blocked] = row
    if (!count(at) || at % 60_000 || at <= previous || at > now ||
        !count(queries) || !count(served) || !count(blocked) || served + blocked > queries ||
        !Number.isSafeInteger(total + queries)) throw new Error('Invalid DNS history counts')
    total += queries
    previous = at
    Object.freeze(row)
  }
  return Object.freeze({status:'ready',rows:Object.freeze(page.rows)})
}
