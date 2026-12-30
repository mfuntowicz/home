import {validateCommand, validateCursor} from './contracts.js'

/**
 * Minimal HomeGateway contract used by the component tree.
 *
 * @typedef {{epoch: string, seq: number}} Cursor
 * @typedef {{id: string, entityId: string, expectedRevision: number,
 *   op: 'light.set'|'climate.set'|'cover.set'|'cover.stop',
 *   args: Record<string, unknown>, expiresAt: string}} Command
 * @typedef {Object} HomeGateway
 * @property {(signal: AbortSignal) => Promise<object>} snapshot
 * @property {(after: Cursor, onDelta: (event: object) => void, onGap: (reason?: string) => void,
 *   onView?: (view: object) => void, onWeather?: (weather: object) => void) => (() => void)} subscribe
 * @property {(command: Command, signal: AbortSignal) => Promise<object>} submit
 * @property {(id: string, signal: AbortSignal) => Promise<object>} status
 */

export const HOME_GATEWAY_METHODS = Object.freeze(['snapshot', 'subscribe', 'submit', 'status'])

export function assertHomeGateway(gateway) {
  if (!gateway || typeof gateway !== 'object') throw new TypeError('HomeGateway must be an object')
  for (const method of HOME_GATEWAY_METHODS) {
    if (typeof gateway[method] !== 'function') throw new TypeError('HomeGateway missing ' + method + '()')
  }
  return gateway
}

export function makeCommand({id, entityId, expectedRevision, op, args = {}, expiresAt}) {
  return validateCommand({id, entityId, expectedRevision, op, args, expiresAt})
}

export function normalizeAfterCursor(after) {
  return validateCursor(after, 'after')
}

// The inspector, pins, scenes and simulator all check the current explicit
// binding. A catalog entry alone does not grant control over a replacement.
export function commandBlock(state, entity, op, args = {}) {
  if (!state.connected || !state.writable) return 'home_unavailable'
  if (!entity) return 'unknown_entity'
  if (entity.kind !== op.split('.')[0] || entity.capabilities.readOnly) return 'unsupported_operation'
  if (state.bindingsByZone[entity.zoneId]?.[entity.kind + 'Id'] !== entity.id) return 'unbound_device'
  if (entity.reported.quality !== 'ok') return 'reading_' + entity.reported.quality
  for (const pending of Object.values(state.pendingCommands)) {
    if (pending.command.entityId === entity.id) return 'command_pending'
  }
  const caps = entity.capabilities
  if (op === 'cover.stop' && (!caps.stop || !entity.reported.value.moving)) return 'unsupported_operation'
  if (op === 'light.set' && !caps.onOff) return 'unsupported_operation'
  if (op === 'climate.set') {
    if (args.mode !== undefined && !caps.modes.includes(args.mode)) return 'unsupported_mode'
    if ((caps.lockout || entity.reported.value.lockout) && args.mode !== 'off') return 'lockout'
  }
  for (const key of ['brightnessPct','percentOpen','targetC']) {
    if (args[key] === undefined) continue
    const {min,max,stepC} = caps[key]
    if (!Number.isFinite(args[key]) || args[key] < min || args[key] > max) return 'target_out_of_bounds'
    if (stepC) {
      const step = (args[key]-min) / stepC
      if (Math.abs(step-Math.round(step)) > 1e-8) return 'invalid_step'
    }
  }
  return null
}
