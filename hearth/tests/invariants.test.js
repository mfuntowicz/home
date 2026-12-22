import test from 'node:test'
import assert from 'node:assert/strict'
import {
  applyTaskEdit,
  createUiState,
  selectAgendaDate,
  selectForecastDate
} from '../src/lib/domain/homeState.js'
import {applyCameraDrag, setPlan, turnCamera, zoomCamera} from '../src/lib/domain/cameraGate.js'
import {buildScenePatch, sceneBrightnessVector} from '../src/lib/domain/scenes.js'
import {createFixtureSnapshot} from '../src/lib/domain/fixtures.js'
import {applySnapshot, createEmptyState} from '../src/lib/domain/reducer.js'

test('forecast selection changes only forecast details and never the agenda or house', () => {
  const ui = createUiState({agendaDate: '2026-12-21'})
  const next = selectForecastDate(ui, '2026-12-23')
  assert.equal(next.forecastDate, '2026-12-23')
  assert.equal(next.agendaDate, '2026-12-21')
  assert.equal(next.levelId, ui.levelId)
  assert.equal(next.selectedZoneId, ui.selectedZoneId)
  assert.equal(next.tool, ui.tool)
  assert.equal(next.selectedEnergyStartUtc, ui.selectedEnergyStartUtc)
  assert.equal(next.scenePreset, ui.scenePreset)
  assert.equal(next.message, ui.message)
  assert.strictEqual(next.camera, ui.camera)
  assert.deepEqual(next.camera, {angle: -32, plan: false, zoom: 1})

  const agenda = selectAgendaDate(next, '2026-12-24')
  assert.equal(agenda.agendaDate, '2026-12-24')
  assert.equal(agenda.forecastDate, '2026-12-23')
  assert.strictEqual(agenda.camera, next.camera)
  assert.throws(() => selectForecastDate(ui, 'tomorrow'), RangeError)
})

test('task text edits preserve the complete camera owner and pose', () => {
  const domain = applySnapshot(createEmptyState(), createFixtureSnapshot())
  const ui = createUiState()
  const posed = {...ui, camera: {angle: 73, plan: false, zoom: 1.5}}
  const edited = applyTaskEdit({ui: posed, domain}, 'task.air-filters', 'Replace the air filters')
  assert.equal(edited.domain.tasks['task.air-filters'].text, 'Replace the air filters')
  assert.equal(edited.domain.tasks['task.air-filters'].revision, 2)
  assert.strictEqual(edited.ui, posed)
  assert.strictEqual(edited.ui.camera, posed.camera)
  assert.deepEqual(edited.ui.camera, {angle: 73, plan: false, zoom: 1.5})
  assert.throws(() => applyTaskEdit({ui: posed, domain}, 'task.air-filters', '   '), /task text/)
})

test('camera drag is pose-only, Plan ignores drag and zoom/reset stay bounded', () => {
  let ui = createUiState()
  const startAngle = ui.camera.angle
  ui = applyCameraDrag(ui, {primary: true, button: 0, plan: false, startAngle, startX: 100, clientX: 180})
  assert.equal(ui.camera.angle, (startAngle - 44) % 360)
  assert.equal(ui.selectedZoneId, 'ground.living')
  assert.equal(ui.tool, 'inspect')
  // The drag result is only UI state: it carries no command, entity target or
  // delta for a gateway to execute.
  assert.equal(Object.hasOwn(ui, 'command'), false)
  assert.equal(Object.hasOwn(ui, 'delta'), false)

  const plan = setPlan(ui, true)
  assert.strictEqual(applyCameraDrag(plan, {primary: true, button: 0, plan: true, startAngle: plan.camera.angle, startX: 0, clientX: 100}), plan)
  assert.strictEqual(applyCameraDrag(plan, {primary: false, button: 0, plan: false, startX: 0, clientX: 100}), plan)
  assert.equal(plan.camera.angle, ui.camera.angle, 'Plan switch retains stored azimuth')

  assert.equal(zoomCamera(ui, 'in').camera.zoom, 1.25)
  assert.equal(zoomCamera({...ui, camera: {...ui.camera, zoom: 2.5}}, 'in').camera.zoom, 2.5)
  assert.equal(zoomCamera({...ui, camera: {...ui.camera, zoom: 1}}, 'out').camera.zoom, 1)
  assert.equal(zoomCamera(ui, 'fit').camera.zoom, 1)
  assert.deepEqual(turnCamera(ui, 0).camera, {angle: -32, plan: false, zoom: 1})
})

test('scene patches match regression vectors and leave blinds, targets and unspecified HVAC alone', () => {
  assert.deepEqual(sceneBrightnessVector('welcome'), [85, 70, 80, 0, 0, 45, 0, 0, 0, 0, 0, 0, 80, 100])
  assert.deepEqual(sceneBrightnessVector('movie'), [18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
  assert.deepEqual(sceneBrightnessVector('night'), [0, 0, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 20])
  assert.deepEqual(sceneBrightnessVector('all-off'), Array(14).fill(0))

  const welcome = buildScenePatch('welcome')
  assert.deepEqual(welcome.climates, [{zoneId: 'ground.living', entityId: 'climate.living', mode: 'heat'}])
  assert.equal(welcome.movie, false)
  const movie = buildScenePatch('movie')
  assert.equal(movie.movie, true)
  assert.deepEqual(movie.climates, [])
  const night = buildScenePatch('night')
  assert.deepEqual(night.climates, [])
  const allOff = buildScenePatch('all-off')
  assert.equal(allOff.climates.length, 9)
  assert.ok(allOff.climates.every(climate => climate.mode === 'off'))
  for (const patch of [welcome, movie, night, allOff]) {
    assert.equal(Object.hasOwn(patch, 'covers'), false)
    assert.equal(Object.hasOwn(patch, 'targets'), false)
    assert.ok(patch.lights.every(light => light.entityId !== 'solar.array'))
  }
})
