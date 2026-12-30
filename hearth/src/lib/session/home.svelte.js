import {
  applySnapshot,
  appendLocalNotice,
  createEmptyState,
  dismissLocalNotice,
  markCommandPending,
  reduceDelta,
  resolveCommandReceipt,
  toggleLocalTask,
  upsertLocalTask
} from '../domain/reducer.js'
import {createFixtureGateway} from '../domain/fixtureGateway.js'
import {liveZones} from '../domain/spaceGateway.js'
import {commandBlock, makeCommand} from '../domain/gateway.js'
import {ContractError, decodeReceipt} from '../domain/contracts.js'
import {fixtureForecast, sortedByOrder, sortedNotices} from '../domain/fixtures.js'
import {
  advanceSuggestion,
  applyTaskEdit,
  clearScenePreset,
  createUiState,
  selectAgendaDate,
  selectEnergyStart,
  selectForecastDate,
  selectLevel,
  selectTool,
  selectZone,
  setMessage,
  setSceneVisual,
  DEFAULT_ENERGY_START_UTC
} from '../domain/homeState.js'
import {applyCameraDrag, setPlan, setZoom, turnCamera, zoomCamera} from '../domain/cameraGate.js'
import {buildScenePatch} from '../domain/scenes.js'
import {climateAllowed, currentWatts, countLitZones, bindingForZone, brightnessForZone, climateForZone, solarForZone} from '../domain/viewModel.js'
import {parisDate, parisHour} from '../domain/time.js'
import {isSolarZoneId} from '../domain/ids.js'

const CLIMATE_LABEL = {off: 'Off', heat: 'Heat', cool: 'Cool'}

export class HomeSession {
  domain = $state.raw(createEmptyState())
  liveView = $state.raw(null)
  weather = $state.raw(null)
  ui = $state.raw(createUiState())
  gateway
  #unsubscribe = null
  #abort = $state.raw(null)
  #started = false
  #retry = null
  #retryDelay = 1000
  #heartbeat = null
  #checks = new Map()
  #generation = 0
  #noticeCounter = 0
  #taskCounter = 0

  constructor({gateway = null, now = new Date()} = {}) {
    this.gateway = gateway ?? createFixtureGateway({now})
    // The fixture gateway exposes a synchronous seed for SSR. Live gateways
    // start empty and populate through snapshot() in start().
    const initial = this.gateway.kind === 'fixture' && this.gateway.getSnapshotSync?.()
    if (initial) this.domain = applySnapshot(this.domain, initial)
    const live = this.gateway.kind === 'live'
    if (live) this.domain = {...this.domain, zones:liveZones(now.toISOString())}
    const selectedEnergyStartUtc = this.domain.energy.find(bucket => parisHour(bucket.startUtc) === '12:00')?.startUtc
      ?? this.domain.energy[0]?.startUtc
      ?? DEFAULT_ENERGY_START_UTC
    this.ui = createUiState({
      ...(live ? {levelId:'outside', selectedZoneId:'outside.solar', message:'Solar array selected', agendaDate:parisDate(now)} : {}),
      selectedView: this.gateway.kind === 'fixture' ? 'demo' : 'live',
      forecastDate: this.domain.forecast[0]?.date ?? parisDate(now),
      selectedEnergyStartUtc
    })
  }

  // A resnapshot can reuse the same epoch. Work tied to the old connection
  // must still be discarded, even when both snapshots arrive in one UI turn.
  get connectionSignal() {
    return this.domain.connected && !this.domain.needsResync ? this.#abort?.signal ?? null : null
  }

  get connectionLabel() {
    if (this.gateway.kind === 'live' && (this.domain.status === 'idle' || this.domain.status === 'resync')) return 'Connecting'
    if (!this.domain.connected) return 'Offline'
    if (this.domain.needsResync || this.domain.status === 'resync') return 'Delayed'
    return this.ui.selectedView === 'live' ? 'Live' : 'Demo'
  }

  get meter() {
    return this.domain.connected && !this.domain.needsResync ? this.liveView?.meter ?? null : null
  }

  get watts() {
    return this.gateway.kind === 'live' ? this.meter?.loadW ?? null : currentWatts(this.domain, this.ui.movie)
  }

  get gridWatts() {
    if (this.gateway.kind === 'live') return this.meter?.gridW ?? null
    const solar = solarForZone(this.domain).watts
    return solar === null ? null : this.watts - solar
  }

  get litCount() {
    return countLitZones(this.domain)
  }

  get tasks() {
    return sortedByOrder(this.domain.tasks)
  }

  get notices() {
    return sortedNotices(this.domain.notices)
  }

  get suggestions() {
    return sortedByOrder(this.domain.suggestions).filter(suggestion => !suggestion.expired)
  }

  get activeSuggestion() {
    return this.suggestions[this.ui.suggestionIndex] ?? null
  }

  start() {
    if (this.#started || this.domain.status === 'auth') return
    this.#started = true
    if (this.gateway.kind === 'live' || !this.domain.cursor || this.domain.needsResync) {
      void this.refresh()
    } else {
      this.#abort = new AbortController()
      this.#subscribe()
      void this.#reconcilePending()
    }
  }

  stop() {
    this.#started = false
    this.#closeConnection()
  }

  #closeConnection() {
    this.#generation++
    this.weather = null
    if (this.liveView?.dns) this.liveView = Object.freeze({...this.liveView, dns:null})
    clearTimeout(this.#retry)
    clearTimeout(this.#heartbeat)
    for (const timeout of this.#checks.values()) clearTimeout(timeout)
    this.#checks.clear()
    this.#unsubscribe?.()
    this.#unsubscribe = null
    this.#abort?.abort()
    this.#abort = null
  }

  signedOut() {
    this.stop()
    this.liveView = null
    this.domain = {...createEmptyState(), status:'auth'}
  }

  #scheduleRetry() {
    if (!this.#started) return
    this.#closeConnection()
    this.domain = {...this.domain, connected:false, writable:false, needsResync:true, status:'offline', error:'gateway_unavailable'}
    const delay = Math.min(30000, this.#retryDelay * (1 + Math.random()))
    this.#retryDelay = Math.min(30000, this.#retryDelay * 2)
    this.#retry = setTimeout(() => void this.refresh(), delay)
  }

  #expectHeartbeat() {
    if (this.gateway.kind === 'fixture') return
    clearTimeout(this.#heartbeat)
    this.#heartbeat = setTimeout(() => this.#scheduleRetry(), 45000)
  }

  #subscribe() {
    if (!this.domain.cursor || !this.#started) return
    const generation = this.#generation
    let opening = true
    const unsubscribe = this.gateway.subscribe(
      this.domain.cursor,
      delta => {
        if (generation === this.#generation) this.#onDelta(delta)
      },
      reason => {
        if (generation !== this.#generation) return
        if (reason === 'auth') return this.signedOut()
        if (reason === 'resync' && this.gateway.kind === 'live') {
          this.liveView = null
          this.domain = {...createEmptyState(), zones:liveZones(new Date().toISOString())}
        }
        // A transport failure or an immediate rejection of the snapshot
        // must not spin through repeated subscription attempts.
        if (reason === 'offline' || opening) this.#scheduleRetry()
        else void this.refresh()
      },
      (view, source) => {
        if (generation !== this.#generation) return
        // Keepalives carry the same immutable view, not a new observation.
        this.liveView = view
        // A successful HTTP history read says nothing about the board stream.
        if (source === 'history') return
        this.#retryDelay = 1000
        this.#expectHeartbeat()
      },
      weather => {
        if (generation !== this.#generation) return
        this.weather = weather
        this.#alignForecast(weather.days, parisDate(this.gateway.currentTime()))
      }
    )
    opening = false
    if (generation !== this.#generation || this.domain.needsResync) {
      unsubscribe()
      return
    }
    this.#unsubscribe = unsubscribe
    if (this.gateway.kind === 'fixture') this.#retryDelay = 1000
    this.#expectHeartbeat()
  }

  #onDelta(delta) {
    const connected = this.domain.connected
    const result = reduceDelta(this.domain, delta)
    this.domain = result.state
    if (result.resync) {
      if (this.gateway.kind === 'live') this.#scheduleRetry()
      else void this.refresh()
      return
    }
    if (!result.accepted) return
    if (connected && !this.domain.connected && this.gateway.kind === 'fixture') {
      // Fixture health can cycle offline and back in the same render turn
      // without closing the subscription. Invalidate the old work anyway.
      this.#abort.abort()
      this.#abort = new AbortController()
    }
    this.#retryDelay = 1000
    this.#expectHeartbeat()
    if (delta.kind === 'command.updated' && !this.domain.pendingCommands[delta.id]) this.#clearCheck(delta.id)
    if (!connected && this.domain.connected) void this.#reconcilePending()
    if (delta.kind === 'forecast.replace') this.#alignForecast()
  }

  async refresh() {
    if (!this.#started) return
    this.#closeConnection()
    const generation = this.#generation
    this.#abort = new AbortController()
    const retrying = this.domain.status === 'offline'
    this.domain = {...this.domain, writable:false, needsResync:true, status:retrying ? 'offline' : 'resync'}
    try {
      const snapshot = await this.gateway.snapshot(this.#abort.signal)
      if (generation !== this.#generation) return
      const live = this.gateway.kind === 'live'
      this.domain = applySnapshot(this.domain, live && snapshot.writable !== false ? {...snapshot, writable:false} : snapshot)
      if (live) this.liveView = this.gateway.getLiveView()
      else this.#alignForecast()
      this.#subscribe()
      if (generation === this.#generation) await this.#reconcilePending()
    } catch (error) {
      if (generation !== this.#generation) return
      if (error?.status === 401 || error?.status === 403) this.signedOut()
      else this.#scheduleRetry()
    }
  }

  #alignForecast(days = this.domain.forecast, today = '') {
    const selected = this.ui.forecastDate
    if (selected >= today && days.some(day => day.date === selected)) return
    const first = days.find(day => day.date >= today)
    if (first) this.ui = selectForecastDate(this.ui, first.date)
  }

  selectForecast(date) {
    this.ui = selectForecastDate(this.ui, date)
  }

  selectAgenda(date) {
    this.ui = selectAgendaDate(this.ui, date)
  }

  selectEnergy(startUtc) {
    this.ui = selectEnergyStart(this.ui, startUtc)
  }

  selectZone(zoneId) {
    const zone = this.domain.zones[zoneId]
    if (zone?.levelId === this.ui.levelId) this.ui = selectZone(this.ui, zoneId, zone.displayName)
  }

  inspectZone(zoneId) {
    if (this.domain.zones[zoneId]?.levelId !== this.ui.levelId) return
    this.selectTool('inspect')
    this.activatePin(zoneId)
  }

  selectLevel(levelId) {
    this.ui = selectLevel(this.ui, levelId, this.domain.zones)
  }

  selectTool(tool) {
    this.ui = selectTool(this.ui, tool)
  }

  setPlan(plan) {
    this.ui = setPlan(this.ui, plan)
  }

  turnCamera(by) {
    this.ui = turnCamera(this.ui, by)
  }

  dragCamera(gesture) {
    // This is the only camera-drag path. It cannot submit a HomeGateway command.
    this.ui = applyCameraDrag(this.ui, gesture)
  }

  setCameraZoom(zoom) {
    this.ui = setZoom(this.ui, zoom)
  }

  zoomCamera(direction) {
    this.ui = zoomCamera(this.ui, direction)
  }

  announce(message, record = false) {
    this.ui = setMessage(this.ui, message)
    if (record) {
      this.#noticeCounter++
      this.domain = appendLocalNotice(this.domain, {
        id: 'notice.local-' + this.#noticeCounter,
        text: 'Now · ' + message
      })
    }
  }

  #clearCheck(id) {
    clearTimeout(this.#checks.get(id))
    this.#checks.delete(id)
  }

  #watch(id, generation) {
    this.#clearCheck(id)
    this.#checks.set(id, setTimeout(() => void this.#checkStatus(id,generation), 5000))
  }

  #settle(id, result) {
    const receipt = decodeReceipt(result)
    if (receipt.id !== id) throw new ContractError('unexpected command receipt ID')
    this.domain = resolveCommandReceipt(this.domain, receipt)
    if (!this.domain.pendingCommands[id]) this.#clearCheck(id)
    const outcome = this.domain.receipts[id]
    if (outcome.status === 'rejected') {
      this.announce('Command rejected · ' + (outcome.reason ?? 'unavailable'))
      if (outcome.reason === 'revision_conflict') void this.refresh()
    } else if (outcome.status === 'unknown' || outcome.status === 'unverified') {
      this.announce('Command ' + outcome.status + ' · check the device')
    }
    return outcome
  }

  async #checkStatus(id, generation) {
    if (generation !== this.#generation || !this.#started) return null
    this.#clearCheck(id)
    const pending = this.domain.pendingCommands[id]
    if (!pending) return this.domain.receipts[id]
    if (!this.domain.connected || this.domain.needsResync) return null
    try {
      const result = await this.gateway.status(id, this.#abort.signal)
      if (generation !== this.#generation) return null
      const receipt = this.#settle(id,result)
      if (!this.domain.pendingCommands[id]) return receipt
      if ((this.gateway.currentTime?.() ?? Date.now()) < Date.parse(pending.command.expiresAt)) {
        this.#watch(id,generation)
        return receipt
      }
    } catch (error) {
      if (generation !== this.#generation || error?.name === 'AbortError') return null
    }
    return this.#settle(id,{id,status:'unknown',updatedAt:new Date().toISOString(),reason:'status_unavailable'})
  }

  async #reconcilePending() {
    const ids = Object.keys(this.domain.pendingCommands)
    if (ids.length) await Promise.all(ids.map(id => this.#checkStatus(id,this.#generation)))
  }

  async #submitPhysical({entityId, op, args, message, record = false, review}) {
    const entity = this.domain.entities[entityId]
    const reason = commandBlock(this.domain,entity,op,args)
    if (!this.#started || reason) {
      this.announce('Inspect only · ' + (reason ?? 'home_unavailable').replaceAll('_',' '))
      return null
    }
    const generation = this.#generation
    const deadline = (this.gateway.currentTime?.() ?? Date.now()) + 10000
    const command = makeCommand({
      id: review?.command_id ?? 'demo-' + crypto.randomUUID(),
      entityId,
      expectedRevision: entity.revision,
      op,
      args,
      expiresAt: new Date(review ? Math.min(deadline, review.expires_utc_ms) : deadline).toISOString()
    })
    this.domain = markCommandPending(this.domain, command)
    this.#watch(command.id,generation)
    let receipt
    try {
      const result = await this.gateway.submit(command, this.#abort.signal)
      if (generation !== this.#generation) return null
      receipt = this.#settle(command.id,result)
    } catch (error) {
      if (generation !== this.#generation || error?.name === 'AbortError') return null
      this.announce('Command status unknown · checking')
      receipt = await this.#checkStatus(command.id,generation)
    }
    if (receipt?.status === 'confirmed' && message) {
      if (op === 'light.set' || args.mode !== undefined) this.ui = clearScenePreset(this.ui)
      this.announce(message,record)
    }
    return receipt
  }

  // A review is an absolute change to the original binding, not a fresh
  // toggle of whichever device occupies the room when Confirm is pressed.
  reviewedDemoCommand(review) {
    if (this.gateway.kind !== 'fixture' || !this.connectionSignal ||
        this.domain.cursor.epoch !== review.expected_epoch ||
        this.gateway.currentTime() >= review.expires_utc_ms) return null
    const entity = this.domain.entities[review.target]
    if (!entity || entity.zoneId !== review.zoneId || String(entity.revision) !== review.expected_revision ||
        this.domain.zones[entity.zoneId]?.displayName !== review.name) return null
    const prior = entity.reported.value
    let op, args, message
    if (review.kind === 'brightness' && prior?.brightnessPct === review.old_value) {
      op = 'light.set'
      args = {brightnessPct:review.value}
      message = review.value ? review.value + '% brightness' : 'Lights off'
    } else if (review.kind === 'target_temperature' && prior?.targetC * 10 === review.old_value &&
        prior.mode === review.old_mode) {
      op = 'climate.set'
      args = {mode:'heat', targetC:review.value / 10}
      message = 'Heat at ' + args.targetC + '°C'
    } else return null
    if (commandBlock(this.domain, entity, op, args)) return null
    return {entityId:entity.id, op, args, message:review.name + ' · ' + message, record:true, review}
  }

  confirmDemo(review) {
    const change = this.reviewedDemoCommand(review)
    return change && this.#submitPhysical(change)
  }

  setBrightness(zoneId, brightnessPct) {
    const binding = bindingForZone(this.domain, zoneId)
    const zone = this.domain.zones[zoneId]
    if (!binding.lightId || !zone) {
      this.announce(isSolarZoneId(zoneId) ? 'Solar array is read-only' : 'Inspect only · no light bound')
      return Promise.resolve(null)
    }
    const value = Math.max(0, Math.min(100, Number(brightnessPct)))
    const message = zone.displayName + ' · ' + (value ? value + '% brightness' : 'Lights off')
    return this.#submitPhysical({entityId:binding.lightId, op:'light.set', args:{brightnessPct:value}, message})
  }

  toggleLight(zoneId) {
    return this.setBrightness(zoneId, brightnessForZone(this.domain, zoneId) > 0 ? 0 : 100)
  }

  setClimateMode(zoneId, requestedMode) {
    const binding = bindingForZone(this.domain, zoneId)
    const zone = this.domain.zones[zoneId]
    const climate = climateForZone(this.domain, zoneId)
    if (!binding.climateId || !zone) {
      this.announce('Climate is not available for this location')
      return Promise.resolve(null)
    }
    // Preserve the reference toggle: repeating the active Heat/Cool mode turns
    // it off. Off remains off. Target-only commands never start a unit.
    const mode = requestedMode !== 'off' && climate.mode === requestedMode ? 'off' : requestedMode
    const message = zone.displayName + ' · ' + (mode === 'off' ? 'Climate off' : CLIMATE_LABEL[mode] + ' at ' + climate.targetC + '°C')
    return this.#submitPhysical({entityId:binding.climateId, op:'climate.set', args:{mode}, message, record:true})
  }

  adjustTarget(zoneId, delta) {
    const binding = bindingForZone(this.domain, zoneId)
    const zone = this.domain.zones[zoneId]
    const climate = climateForZone(this.domain, zoneId)
    if (!binding.climateId || !zone) return Promise.resolve(null)
    const targetC = Math.max(climate.minC, Math.min(climate.maxC, Number((climate.targetC + delta).toFixed(2))))
    const message = zone.displayName + ' · Target ' + targetC + '°C'
    return this.#submitPhysical({entityId:binding.climateId, op:'climate.set', args:{targetC}, message})
  }

  setCover(zoneId, percentOpen) {
    const binding = bindingForZone(this.domain, zoneId)
    const zone = this.domain.zones[zoneId]
    if (!binding.coverId || !zone) return Promise.resolve(null)
    const value = Math.max(0, Math.min(100, Number(percentOpen)))
    const message = zone.displayName + ' · Blinds ' + value + '% open'
    return this.#submitPhysical({entityId:binding.coverId, op:'cover.set', args:{percentOpen:value}, message})
  }

  stopCover(zoneId) {
    const binding = bindingForZone(this.domain, zoneId)
    if (!binding.coverId) return Promise.resolve(null)
    const message = (this.domain.zones[zoneId]?.displayName ?? zoneId) + ' · Blinds stopped'
    return this.#submitPhysical({entityId:binding.coverId, op:'cover.stop', args:{}, message})
  }

  activatePin(zoneId) {
    if (this.domain.zones[zoneId]?.levelId !== this.ui.levelId) return
    this.selectZone(zoneId)
    if (isSolarZoneId(zoneId)) {
      const solarStart = this.domain.energy.find(bucket => parisHour(bucket.startUtc) === '15:00')?.startUtc
      if (solarStart) this.ui = selectEnergyStart(this.ui, solarStart)
      const {watts} = solarForZone(this.domain,zoneId)
      this.announce(watts === null ? 'Solar reading unavailable' : `Solar array · ${watts} W now`)
      return
    }
    if (this.ui.tool === 'lights') return this.toggleLight(zoneId)
    if ((this.ui.tool === 'heat' || this.ui.tool === 'cool') && climateAllowed(this.ui.levelId))
      return this.setClimateMode(zoneId, this.ui.tool)
  }

  addTask(text) {
    const value = String(text ?? '').trim()
    if (!value || value.length > 70) return false
    let id
    do {
      this.#taskCounter++
      id = 'task.local-' + this.#taskCounter
    } while (this.domain.tasks[id])
    const order = Math.max(-1, ...this.tasks.map(task => task.order ?? 0)) + 1
    this.domain = upsertLocalTask(this.domain, {id, text: value, done: false, order})
    return true
  }

  toggleTask(id) {
    this.domain = toggleLocalTask(this.domain, id)
  }

  editTask(id, text) {
    try {
      const next = applyTaskEdit({ui: this.ui, domain: this.domain}, id, text)
      // applyTaskEdit deliberately returns the same UI owner/camera object.
      this.domain = next.domain
      return true
    } catch {
      return false
    }
  }

  dismissNotice(id) {
    this.domain = dismissLocalNotice(this.domain, id)
  }

  dismissSuggestion() {
    // Advancing a proposal performs no device or domain writes.
    this.ui = advanceSuggestion(this.ui)
  }

  async applySuggestion() {
    const suggestion = this.activeSuggestion
    if (!suggestion) return
    let receipts, message
    if (suggestion.id === 'suggestion.dining-kitchen-off') {
      receipts = await Promise.all([this.setBrightness('ground.dining',0), this.setBrightness('ground.kitchen',0)])
      message = 'Dining and kitchen lights switched off'
    } else if (suggestion.id === 'suggestion.living-blinds-open') {
      receipts = [await this.setCover('ground.living',100)]
      message = 'Living room blinds opened'
    } else return
    if (!this.#started) return
    if (!receipts.every(receipt => receipt?.status === 'confirmed')) {
      this.announce('Suggestion not fully confirmed · check the affected rooms')
      return
    }
    this.announce(message,true)
    if (this.activeSuggestion?.id === suggestion.id) this.ui = advanceSuggestion(this.ui)
  }

  async applyScene(sceneId) {
    const patch = buildScenePatch(sceneId,this.domain.bindingsByZone)
    const steps = [
      ...patch.lights.map(({entityId,brightnessPct}) => ({entityId,op:'light.set',args:{brightnessPct}})),
      ...patch.climates.map(({entityId,mode}) => ({entityId,op:'climate.set',args:{mode}}))
    ]
    for (const {entityId,op,args} of steps) {
      const blocked = commandBlock(this.domain,this.domain.entities[entityId],op,args)
      if (blocked) {
        this.announce('Scene unavailable · ' + blocked.replaceAll('_',' '))
        return
      }
    }
    const generation = this.#generation
    const receipts = await Promise.all(steps.map(step => this.#submitPhysical(step)))
    if (!this.#started || generation !== this.#generation) return
    const failed = receipts.filter(receipt => receipt?.status !== 'confirmed').length
    if (failed) {
      this.ui = clearScenePreset(this.ui)
      this.announce(`Scene mixed · ${failed} of ${steps.length} actions not confirmed`)
      return
    }
    this.ui = setSceneVisual(this.ui, sceneId, patch.movie, patch.message)
    this.announce(patch.message,true)
  }

  rollForecast(instant) {
    if (this.gateway.kind !== 'fixture') {
      if (this.weather) this.#alignForecast(this.weather.days, parisDate(instant))
      return
    }
    const forecast = fixtureForecast(instant)
    this.domain = {...this.domain, forecast}
    this.ui = selectForecastDate(this.ui, forecast[0].date)
  }

  pendingForZone(zoneId) {
    const binding = bindingForZone(this.domain, zoneId)
    const ids = new Set([binding.lightId, binding.coverId, binding.climateId, binding.solarId].filter(Boolean))
    for (const pending of Object.values(this.domain.pendingCommands)) {
      if (ids.has(pending.command.entityId)) return pending.receipt?.status === 'accepted' ? 'Checking…' : 'Pending…'
    }
    return ''
  }
}
