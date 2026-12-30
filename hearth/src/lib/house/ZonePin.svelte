<script>
  import {Sun, Lightbulb, Flame, Snowflake, Droplets, Zap} from '@lucide/svelte'
  import {isTap} from '../domain/cameraGate.js'
  let {pin, style, onActivate} = $props()
  let press = null
  let tapped = false

  function begin(event) {
    tapped = false
    if (!event.isPrimary || event.button !== 0 || press) return
    event.currentTarget.setPointerCapture(event.pointerId)
    press = {pointerId:event.pointerId, x:event.clientX, y:event.clientY, moved:false}
  }

  function end(event) {
    if (press?.pointerId !== event.pointerId) return
    tapped = event.type === 'pointerup' && isTap(press,event)
    press = null
  }

  function activate(event) {
    // Keyboard and assistive activation have no pointer click count. A pointer
    // click, in contrast, must have begun and ended as a tap on this button.
    if (!event.detail || tapped) onActivate?.(pin.id)
    tapped = false
  }
</script>

<button
  class="pin"
  data-live={pin.dataLive}
  data-tool={pin.dataTool}
  aria-pressed={pin.selected}
  data-zone={pin.grid ? undefined : pin.id}
  data-grid={pin.grid || undefined}
  title={pin.title}
  {style}
  aria-label={pin.ariaLabel}
  onpointerdown={begin}
  onpointermove={event => {
    if (press?.pointerId === event.pointerId && !isTap(press,event)) press.moved = true
  }}
  onpointerup={end}
  onpointercancel={end}
  onlostpointercapture={end}
  onclick={activate}
>
  <span>
    {#if pin.icon === 'sun'}<Sun />
    {:else if pin.icon === 'light'}<Lightbulb />
    {:else if pin.icon === 'flame'}<Flame />
    {:else if pin.icon === 'snow'}<Snowflake />
    {:else if pin.icon === 'drop'}<Droplets />
    {:else if pin.icon === 'grid'}<Zap />{/if}
    {pin.reading}
  </span>
</button>

<style>
  .pin[data-grid="import"] span { background:#1c3b62f5; color:#ffe6a8; border-color:#d9bd77 }
  .pin[data-grid="export"] span { background:#0e413bf5; color:#b8f5dd; border-color:#72bda6 }
  .pin[data-grid="balanced"] span { background:#203549f5; color:#d8e9ff; border-color:#8db1d6 }
  .pin[data-grid="unavailable"] span { background:#2b303bf5; color:#c3c9d3; border-color:#77808f }
  .pin[data-grid] span { font-weight:600 }
</style>
