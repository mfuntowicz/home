<script>
  import {untrack} from 'svelte'
  import {render} from '../../house.js'
  import {isTap, pickZone} from '../domain/cameraGate.js'

  let {rendererHome, levelId, cameraPose, modelWidth = 340, zoom = 1, onDrag, onResize, onInspect} = $props()
  let canvas = $state(null)
  let dragging = $state(false)
  let drag = null
  let frame = 0
  let picks = null
  let displayed = null

  // Only pixel-relevant inputs schedule work. Task, clock and weather updates
  // can recreate parent objects without repainting an identical house.
  const renderKey = $derived([
    rendererHome.level,
    rendererHome.selected,
    rendererHome.movie,
    rendererHome.levels.join(','),
    rendererHome.open.join(','),
    cameraPose.angle,
    cameraPose.plan,
    modelWidth,
    dragging
  ].join('|'))

  $effect(() => {
    const node = canvas
    if (!node) return
    const resize = new ResizeObserver(() => {
      if (node.clientWidth) onResize?.(node.clientWidth)
    })
    resize.observe(node)

    function start(event) {
      if (drag || !event.isPrimary || event.button !== 0) return
      node.setPointerCapture(event.pointerId)
      drag = {pointerId:event.pointerId, x:event.clientX, y:event.clientY, angle:cameraPose.angle,
        key:renderKey, zoom, moved:false}
    }
    function move(event) {
      if (!drag || drag.pointerId !== event.pointerId || isTap(drag,event)) return
      drag.moved = true
      if (cameraPose.plan) return
      dragging = true
      onDrag?.({
        primary: true,
        button: 0,
        plan: cameraPose.plan,
        startAngle: drag.angle,
        startX: drag.x,
        clientX: event.clientX
      })
    }
    function end(event) {
      if (!drag || drag.pointerId !== event.pointerId) return
      const start = drag
      drag = null
      dragging = false
      if (node.hasPointerCapture?.(event.pointerId)) node.releasePointerCapture(event.pointerId)
      if (event.type !== 'pointerup' || !isTap(start,event) || !picks || displayed !== renderKey ||
          start.key !== displayed || start.zoom !== zoom) return
      const zone = pickZone(picks,node.width,node.height,node.getBoundingClientRect(),event,levelId)
      if (zone) onInspect?.(zone)
    }
    const events = {
      pointerdown: start,
      pointermove: move,
      pointerup: end,
      pointercancel: end,
      lostpointercapture: end
    }
    for (const [key, handler] of Object.entries(events)) node.addEventListener(key, handler)
    return () => {
      resize.disconnect()
      for (const [key, handler] of Object.entries(events)) node.removeEventListener(key, handler)
      if (drag && node.hasPointerCapture(drag.pointerId)) node.releasePointerCapture(drag.pointerId)
      picks = null
      displayed = null
      drag = null
    }
  })

  $effect(() => {
    const key = renderKey
    const node = canvas
    if (!node) return
    const data = untrack(() => rendererHome)
    const pose = untrack(() => cameraPose)
    const width = modelWidth
    const isDragging = dragging
    frame = requestAnimationFrame(() => {
      const pixelWidth = isDragging ? 396 : Math.max(680, Math.min(1460, Math.round(width * 2)))
      const pixelHeight = Math.round(pixelWidth / 1.23)
      if (!isDragging && picks?.length !== pixelWidth*pixelHeight) picks = new Uint16Array(pixelWidth*pixelHeight)
      const rgba = render(pixelWidth, pixelHeight, data, pose.angle, pose.plan, isDragging ? null : picks)
      node.width = pixelWidth
      node.height = pixelHeight
      node.getContext('2d').putImageData(new ImageData(rgba, pixelWidth, pixelHeight), 0, 0)
      displayed = isDragging ? null : key
    })
    return () => cancelAnimationFrame(frame)
  })
</script>

<div class="viewport" role="img" aria-label="House model. Use the room pins or selected zone list to inspect a room.">
  <canvas
    bind:this={canvas}
    class={cameraPose.plan ? 'fixedview' : 'orbit'}
    style={'transform:scale(' + zoom + ');transform-origin:50% 50%'}
  ></canvas>
</div>

<style>
  .viewport {
    position: absolute;
    inset: 0;
  }
</style>
