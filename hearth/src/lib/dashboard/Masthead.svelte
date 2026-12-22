<script>
  import {Box, Zap, Lightbulb} from '@lucide/svelte'
  let {watts = 0, litCount = 0, connection = 'Demo'} = $props()
</script>

<header class="mast">
  <strong><Box />Hearth <span>Maison</span></strong>
  <div class="status" role="group" aria-label="Home power and connection">
    <span><Zap />{watts} W</span>
    <span><Lightbulb />{litCount} on</span>
    <small title={connection === 'Demo' ? 'Fixture simulation; no live home connection' : 'Home heartbeat: ' + connection}>{connection}</small>
  </div>
</header>
