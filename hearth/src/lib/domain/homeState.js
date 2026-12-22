import {LEVEL_DEFS, TOOL_BY_ID, ZONES_BY_LEVEL, firstZoneForLevel} from './ids.js'
import {upsertLocalTask} from './reducer.js'

export const DEFAULT_ENERGY_START_UTC = '2026-12-22T11:00:00Z'
export const INITIAL_AGENDA_DATE = '2026-12-22'
export const INITIAL_FORECAST_DATE = '2026-12-22'

export function createUiState(overrides = {}) {
  return {
    selectedView: 'demo',
    levelId: 'ground',
    selectedZoneId: 'ground.living',
    tool: 'inspect',
    forecastDate: INITIAL_FORECAST_DATE,
    agendaDate: INITIAL_AGENDA_DATE,
    selectedEnergyStartUtc: DEFAULT_ENERGY_START_UTC,
    scenePreset: 'welcome',
    movie: false,
    suggestionIndex: 0,
    message: 'Living room selected',
    ...overrides,
    camera: {...(overrides.camera ?? {angle: -32, plan: false, zoom: 1})}
  }
}

function sameOrNext(ui, patch) {
  const changed = Object.entries(patch).some(([key, value]) => ui[key] !== value)
  return changed ? {...ui, ...patch} : ui
}

// Forecast selection is intentionally isolated from agenda, house pose, task
// drafts and every device value. Only the details driven by forecastDate move.
export function selectForecastDate(ui, date) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) throw new RangeError('Invalid forecast civil date')
  return sameOrNext(ui, {forecastDate: date})
}

export function selectAgendaDate(ui, date) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) throw new RangeError('Invalid agenda civil date')
  return sameOrNext(ui, {agendaDate: date})
}

export function selectEnergyStart(ui, startUtc) {
  if (!Number.isFinite(Date.parse(startUtc))) throw new RangeError('Invalid energy interval start')
  return sameOrNext(ui, {selectedEnergyStartUtc: startUtc})
}

export function selectZone(ui, zoneId, displayName) {
  if (!displayName) throw new RangeError('A zone display name is required')
  return sameOrNext(ui, {selectedZoneId: zoneId, message: displayName + ' selected'})
}

export function selectLevel(ui, levelId, zones) {
  const level = LEVEL_DEFS.find(item => item.id === levelId)
  if (!level) throw new RangeError('Unknown level: ' + levelId)
  const selectedZoneId = firstZoneForLevel(levelId)
  const zone = zones[selectedZoneId]
  if (!zone) throw new RangeError('Missing zone for level: ' + levelId)
  const clearClimate = (levelId === 'outside' || levelId === 'basement') && ['heat', 'cool'].includes(ui.tool)
  return {
    ...ui,
    levelId,
    selectedZoneId,
    tool: clearClimate ? 'inspect' : ui.tool,
    message: level.label + ' · ' + zone.displayName
  }
}

export function selectTool(ui, tool) {
  if (!Object.hasOwn(TOOL_BY_ID, tool)) throw new RangeError('Unknown tool: ' + tool)
  if (['heat', 'cool'].includes(tool) && !['ground', 'upstairs'].includes(ui.levelId)) return ui
  return sameOrNext(ui, {tool})
}

export function setMessage(ui, message) {
  return sameOrNext(ui, {message})
}

export function setSceneVisual(ui, sceneId, movie, message) {
  return {...ui, scenePreset: sceneId, movie, message}
}

export function clearScenePreset(ui) {
  return ui.scenePreset === 'mixed' ? ui : {...ui, scenePreset: 'mixed'}
}

export function advanceSuggestion(ui, message = ui.message) {
  return {...ui, suggestionIndex: ui.suggestionIndex + 1, message}
}

// App-level task edit invariant: the domain task map changes, while the entire
// UI owner (including camera object identity) is retained. This is also the
// helper used by the fixture session for text edits.
export function applyTaskEdit(appState, taskId, text) {
  const task = appState.domain.tasks[taskId]
  if (!task) throw new RangeError('Unknown task: ' + taskId)
  return {
    ...appState,
    ui: appState.ui,
    domain: upsertLocalTask(appState.domain, {...task, text})
  }
}

export function zoneIdsForUi(ui) {
  return ZONES_BY_LEVEL[ui.levelId]
}
