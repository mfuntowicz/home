import {INITIAL_BRIGHTNESS} from './fixtures.js'
import {
  SCENE_DEFS,
  ZONE_IDS_BY_LEGACY_INDEX,
  BINDINGS_BY_ZONE,
  isConditionedZoneId,
  isSolarZoneId
} from './ids.js'

function brightnessAt(sceneId, legacyIndex) {
  if (sceneId === 'welcome') return INITIAL_BRIGHTNESS[legacyIndex]
  if (sceneId === 'movie') return legacyIndex === 0 ? 18 : 0
  if (sceneId === 'night') return legacyIndex === 5 || legacyIndex === 13 ? 20 : 0
  return 0
}

// Explicit patches by stable entity ID. Covers, targets and unspecified climate
// modes are absent on purpose and therefore persist exactly as in the demo.
export function buildScenePatch(sceneId, bindings = BINDINGS_BY_ZONE) {
  const scene = SCENE_DEFS.find(item => item.id === sceneId)
  if (!scene) throw new RangeError('Unknown scene: ' + sceneId)
  const lights = []
  for (const [legacyIndex, zoneId] of ZONE_IDS_BY_LEGACY_INDEX.entries()) {
    if (isSolarZoneId(zoneId)) continue
    lights.push({zoneId, entityId:bindings[zoneId]?.lightId, brightnessPct:brightnessAt(sceneId,legacyIndex)})
  }
  const climates = []
  if (sceneId === 'welcome') {
    climates.push({zoneId:'ground.living', entityId:bindings['ground.living']?.climateId, mode:'heat'})
  } else if (sceneId === 'all-off') {
    for (const zoneId of ZONE_IDS_BY_LEGACY_INDEX) {
      if (isConditionedZoneId(zoneId)) climates.push({zoneId, entityId:bindings[zoneId]?.climateId, mode:'off'})
    }
  }
  return {
    sceneId,
    movie: sceneId === 'movie',
    lights,
    climates,
    message: scene.label + ' · ' + scene.message
  }
}

export function sceneBrightnessVector(sceneId) {
  return ZONE_IDS_BY_LEGACY_INDEX.map((zoneId, index) => isSolarZoneId(zoneId) ? 0 : brightnessAt(sceneId, index))
}
