import {ZONE_IDS_BY_LEGACY_INDEX, ZONE_LEVEL_BY_ID} from './ids.js'

// Camera gestures are deliberately isolated from HomeGateway. This module has
// no command/submit dependency: pointer movement can only return a new UI pose.
export function wrapAngle(angle) {
  return angle % 360
}

export function applyCameraDrag(ui, {
  primary = true,
  button = 0,
  plan = ui.camera.plan,
  startAngle = ui.camera.angle,
  startX,
  clientX
}) {
  if (ui.camera.plan || !primary || button !== 0 || plan || !Number.isFinite(startAngle) ||
      !Number.isFinite(startX) || !Number.isFinite(clientX)) return ui
  const angle = wrapAngle(startAngle - 0.55 * (clientX - startX))
  if (angle === ui.camera.angle) return ui
  return {...ui, camera: {...ui.camera, angle}}
}

export function turnCamera(ui, by) {
  if (by === 0) return {...ui, camera: {angle: -32, plan: false, zoom: 1}}
  return {...ui, camera: {...ui.camera, plan: false, angle: wrapAngle(ui.camera.angle + by)}}
}

export function setPlan(ui, plan) {
  // Stored azimuth survives Plan/3D switches.
  return ui.camera.plan === plan ? ui : {...ui, camera: {...ui.camera, plan: Boolean(plan)}}
}

export function setZoom(ui, zoom) {
  const value = Math.max(1, Math.min(2.5, Number(zoom)))
  if (!Number.isFinite(value)) return ui
  return value === ui.camera.zoom ? ui : {...ui, camera: {...ui.camera, zoom: value}}
}

export function zoomCamera(ui, direction) {
  if (direction === 'fit') return setZoom(ui, 1)
  const step = direction === 'in' ? 0.25 : direction === 'out' ? -0.25 : 0
  return setZoom(ui, ui.camera.zoom + step)
}

export function isTap(start, event) {
  return start.pointerId === event.pointerId && !start.moved &&
    Math.hypot(event.clientX - start.x, event.clientY - start.y) <= 5
}

export function pickZone(picks, width, height, rect, point, levelId) {
  const u = (point.clientX - rect.left) / rect.width
  const v = (point.clientY - rect.top) / rect.height
  if (!(u >= 0 && u <= 1 && v >= 0 && v <= 1)) return null
  const x = Math.min(width-1, Math.floor(u*width))
  const y = Math.min(height-1, Math.floor(v*height))
  const zoneId = ZONE_IDS_BY_LEGACY_INDEX[picks[y*width+x]-1]
  return ZONE_LEVEL_BY_ID[zoneId] === levelId ? zoneId : null
}
