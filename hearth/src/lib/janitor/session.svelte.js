import {untrack} from 'svelte'
import {dnsWindow} from '../domain/dnsWindow.js'
import {demoAnswer, demoPrompts, demoSummary} from './demo.js'

const MAX_ENTRIES = 24
const MAX_PENDING = 4
const STALE = 'State changed. Ask again to review.'
const EXPIRED = 'Review expired. Ask again.'
const UNKNOWN = 'Outcome unknown · check the device'
const outcomes = {
  confirmed:'Confirmed', assumed:'Assumed · check the device', unverified:'Unverified · check the device',
  unknown:UNKNOWN, failed:'Failed', rejected:'Rejected', expired:'Expired', conflict:STALE
}
const livePrompts = {
  overview:['How much solar are we using?', 'Which lights are on?', 'What’s the temperature inside?'],
  lights:['Which lights are on?', 'How bright are the lights?'],
  climate:['Which rooms are set to heat?', 'What are the room temperatures?'],
  network:['How many DNS queries were blocked?', 'How many requests were served?']
}

function liveSummary(home, view) {
  if (view === 'network') {
    const dns = home.liveView.dns
    if (dns?.status === 'ready') {
      const {stale, totals, coverage} = dnsWindow(dns.rows, home.gateway.currentTime(), 60)
      if (totals && !stale) {
        const period = coverage === 1440 ? 'the past 24 hours' : 'the available minutes'
        return `DNS blocked ${totals.blocked.toLocaleString('en-US')} of ${totals.queries.toLocaleString('en-US')} requests in ${period}.`
      }
    }
    return 'No current DNS totals are available.'
  }
  if (view === 'lights' || view === 'climate') {
    const light = view === 'lights'
    let total = 0, active = 0
    for (const binding of Object.values(home.domain.bindingsByZone)) {
      const entity = home.domain.entities[light ? binding.lightId : binding.climateId]
      if (entity?.reported.quality !== 'ok') continue
      total++
      const value = entity.reported.value
      if (light ? value.brightnessPct > 0 : value.mode !== 'off') active++
    }
    if (total) return light ? `Lights on: ${active} of ${total} reporting.` : `Climate units set to heat or cool: ${active} of ${total} reporting.`
    return light ? 'Ask about the lights shared by your home.' : 'Ask about room temperatures or climate settings.'
  }
  const meter = home.meter
  if (meter?.loadW == null) return 'Ask about the readings shared by your home.'
  let text = `Your home is using ${meter.loadW} W.`
  if (meter.solarW != null) text += ` Solar is generating ${meter.solarW} W.`
  if (meter.gridW > 0) text += ` The grid supplies ${meter.gridW} W.`
  if (meter.gridW < 0) text += ` You’re exporting ${-meter.gridW} W.`
  return text
}

// The floorplan can combine multiple capabilities and has local revision
// counters. Only the original projected signal can validate a live review.
function liveCurrent(home, proposal) {
  if (home.domain.cursor.epoch !== proposal.expected_epoch) return false
  for (const device of home.liveView.devices) {
    const signal = device.signals.find(item => item.target === proposal.target)
    if (signal) return device.available && device.name === proposal.name && signal.quality === 'confirmed' &&
      signal.kind === proposal.kind && signal.unit === proposal.unit && signal.value === proposal.old_value &&
      signal.revision === proposal.expected_revision
  }
  return false
}

class Exchange {
  text = $state('')
  view = $state(null)
  proposal = $state.raw(null)
  outcome = $state('')

  constructor(id, prompt) {
    this.id = id
    this.prompt = prompt
  }
}

export class JanitorSession {
  entries = $state([])
  #request = $state.raw(null)
  #home
  #release
  #nextId = 0
  #review = null
  #pending = new Map()
  #destroyed = false

  constructor(home) {
    this.#home = home
    // Only the shared home stream can invalidate work or restart status reads.
    // Transcript edits and arriving tokens must never retrigger network calls.
    this.#release = $effect.root(() => {
      $effect(() => {
        const link = home.connectionSignal
        const available = this.available
        const domain = home.domain
        untrack(() => this.#sync(domain, link, available))
      })
    })
  }

  get busy() {
    return this.#request !== null
  }

  get available() {
    if (this.#destroyed || !this.#home.connectionSignal) return false
    const {gateway, liveView} = this.#home
    return gateway.kind === 'fixture' || (gateway.kind === 'live' && liveView?.janitor === true)
  }

  summary(view) {
    const home = this.#home
    if (!home.domain.connected || home.domain.needsResync) return 'Waiting for a fresh connection to your home.'
    if (home.gateway.kind === 'fixture') return demoSummary(home, view)
    return this.available ? liveSummary(home, view) : 'Janitor is not enabled on this connection.'
  }

  prompts(view) {
    return (this.#home.gateway.kind === 'fixture' ? demoPrompts : livePrompts)[view]
  }

  #sync(domain, link, available) {
    if (domain.status === 'auth') return this.destroy()
    if (this.#request && (!available || this.#request.link !== link)) this.#interrupt('Connection interrupted. Ask again.')
    if (this.#review) {
      const problem = this.#reviewProblem()
      if (problem) this.#withdraw(problem)
    }
    for (const command of this.#pending.values()) {
      if (this.#home.gateway.kind === 'fixture') {
        const receipt = domain.receipts[command.id]
        if (receipt && outcomes[receipt.status]) this.#finish(command, outcomes[receipt.status])
      } else if (command.link !== link) {
        this.#track(command, link)
      }
    }
  }

  async send(question, view) {
    const prompt = question.trim()
    if (!prompt || this.busy || !this.available || !Object.hasOwn(livePrompts, view)) return
    this.#withdraw('Superseded')
    if (this.entries.length === MAX_ENTRIES) {
      const oldest = this.entries.findIndex(entry => entry.outcome !== 'Pending')
      this.entries.splice(oldest, 1)
    }
    const valid = /^(?!\/).{1,400}$/su.test(prompt) && !/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\ud800-\udfff]/u.test(prompt)
    const entry = new Exchange(++this.#nextId, valid ? prompt : 'Invalid question')
    this.entries.push(entry)
    if (!valid) {
      entry.text = 'Use up to 400 characters without slash commands or control characters.'
      return
    }
    const home = this.#home
    if (home.gateway.kind === 'fixture') {
      const answer = demoAnswer(home, prompt)
      entry.text = answer.text
      this.#complete(entry, answer)
      return
    }
    const request = {entry, link:home.connectionSignal, controller:new AbortController()}
    this.#request = request
    try {
      const answer = await home.gateway.askJanitor({question:prompt, view}, text => {
        if (this.#request === request && home.connectionSignal === request.link) entry.text += text
      }, request.controller.signal)
      if (this.#request !== request) return
      if (!this.available || home.connectionSignal !== request.link) return this.#interrupt('Connection interrupted. Ask again.')
      this.#complete(entry, answer)
    } catch (error) {
      if (this.#request !== request) return
      if (home.connectionSignal !== request.link) return this.#interrupt('Connection interrupted. Ask again.')
      if (error?.status === 401) return this.#signedOut()
      entry.text = error?.status === 429 ? 'Janitor is busy. Please try again later.' :
        error?.status === 403 ? 'Access denied.' : 'Janitor couldn’t finish this reply. Please ask again.'
    } finally {
      if (this.#request === request) this.#request = null
    }
  }

  // Deltas are plain text. A review only exists after a complete typed answer.
  #complete(entry, {proposal, view, reviewSignal}) {
    if (Object.hasOwn(livePrompts, view)) entry.view = view
    if (!entry.text) entry.text = proposal ? 'Review this change before confirming.' : 'No answer was returned.'
    if (!proposal) return
    entry.proposal = proposal
    // A batched stream update can revoke a review and restore the same
    // reading before the next reactive update. Revocation is permanent.
    const revoke = () => this.#withdraw(STALE)
    this.#review = {entry, link:this.#home.connectionSignal, reviewSignal, revoke}
    if (reviewSignal?.aborted) return revoke()
    reviewSignal?.addEventListener('abort', revoke)
    const problem = this.#reviewProblem()
    if (problem) return this.#withdraw(problem)
    const remaining = proposal.expires_utc_ms - this.#home.gateway.currentTime()
    this.#review.timer = setTimeout(() => this.#withdraw(EXPIRED), remaining)
  }

  #reviewProblem() {
    const {entry, link} = this.#review
    const proposal = entry.proposal
    const home = this.#home
    if (!this.available || link !== home.connectionSignal) return STALE
    if (home.gateway.currentTime() >= proposal.expires_utc_ms) return EXPIRED
    if (this.#pending.has(proposal.target)) return 'A change to this device is already pending.'
    if (this.#pending.size >= MAX_PENDING) return 'Wait for pending changes before requesting another.'
    const current = home.gateway.kind === 'fixture' ? home.reviewedDemoCommand(proposal) : liveCurrent(home, proposal)
    return current ? null : STALE
  }

  #withdraw(outcome) {
    if (!this.#review) return
    this.#review.reviewSignal?.removeEventListener('abort', this.#review.revoke)
    clearTimeout(this.#review.timer)
    this.#review.entry.outcome = outcome
    this.#review = null
  }

  cancel(entry) {
    if (entry === this.#review?.entry) this.#withdraw('Cancelled')
  }

  async confirm(entry) {
    if (!this.#review || entry !== this.#review.entry) return
    const problem = this.#reviewProblem()
    if (problem) return this.#withdraw(problem)
    this.#withdraw('Pending')
    const {target, command_id:id} = entry.proposal
    const command = {id, target, entry, remaining:30_000}
    this.#pending.set(target, command)
    const home = this.#home
    if (home.gateway.kind === 'live') return this.#track(command, home.connectionSignal, true)

    // The existing fixture command watcher owns reconciliation after a gap.
    const result = await home.confirmDemo(entry.proposal)
    const receipt = home.domain.receipts[id] ?? result
    if (!home.domain.pendingCommands[id]) this.#finish(command, outcomes[receipt?.status] ?? STALE)
  }

  #finish(command, outcome) {
    if (this.#pending.get(command.target) !== command) return
    this.#pending.delete(command.target)
    this.#pause(command)
    if (command.entry) command.entry.outcome = outcome
  }

  #pause(command) {
    clearTimeout(command.timer)
    clearTimeout(command.deadline)
    if (command.controller) {
      // Pause the online budget during a gap; a resync must not renew it.
      command.remaining -= performance.now() - command.started
      command.controller.abort()
      command.controller = null
    }
  }

  // A submitted ID outlives the stream that sent it. Reconnection, lost
  // acknowledgements and subsequent checks can only perform scoped GETs.
  #track(command, link, submit = false) {
    this.#pause(command)
    command.link = link
    if (!link) return
    command.controller = new AbortController()
    command.started = performance.now()
    command.deadline = setTimeout(() => this.#finish(command, UNKNOWN), command.remaining)
    return this.#check(command, submit)
  }

  async #check(command, submit = false) {
    const {link, id, controller} = command
    const signal = AbortSignal.any([controller.signal, link])
    const {gateway} = this.#home
    try {
      const receipt = submit ? await gateway.confirmJanitor(id, signal) : await gateway.janitorStatus(id, signal)
      if (signal.aborted) return
      if (receipt.command_id === id && outcomes[receipt.status] && !(submit && receipt.status === 'unknown')) {
        return this.#finish(command, outcomes[receipt.status])
      }
    } catch (error) {
      if (submit && error?.code === 'JANITOR_UNSENT') return this.#finish(command, STALE)
      if (signal.aborted) return
      if (error?.status === 401) return this.#signedOut()
      if (error?.status === 403) return this.#finish(command, 'Access denied')
      if (submit && error?.status === 409) return this.#finish(command, STALE)
      if (submit && [400, 422, 429].includes(error?.status)) return this.#finish(command, 'Rejected')
    }
    command.timer = setTimeout(() => void this.#check(command), 1500)
  }

  #interrupt(text) {
    const request = this.#request
    if (!request) return
    this.#request = null
    request.controller.abort()
    request.entry.text = text
  }

  stop() {
    this.#interrupt('Reply stopped.')
  }

  clear() {
    this.stop()
    this.#withdraw('Cancelled')
    this.entries = []
    // Clearing the transcript is not cancellation of a physical command.
    for (const command of this.#pending.values()) command.entry = null
  }

  #signedOut() {
    this.#home.signedOut()
    this.destroy()
  }

  destroy() {
    if (this.#destroyed) return
    this.#destroyed = true
    this.#release()
    this.clear()
    for (const command of this.#pending.values()) this.#pause(command)
    this.#pending.clear()
  }
}
