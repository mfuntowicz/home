<script>
  import {Sun, Lightbulb, Flame, Snowflake, Droplets} from '@lucide/svelte'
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
  data-zone={pin.id}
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
    {:else if pin.icon === 'drop'}<Droplets />{/if}
    {pin.reading}
  </span>
</button>
