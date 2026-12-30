<script>
  import {Box, Zap, LayoutGrid, Lightbulb, Thermometer, Wifi} from '@lucide/svelte'

  let {views, view, onNavigate, watts, litCount, connection} = $props()
  const icons = {overview:LayoutGrid, lights:Lightbulb, climate:Thermometer, network:Wifi}

  function open(event, page) {
    if (event.button || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return
    event.preventDefault()
    onNavigate(page)
  }
</script>

<header class="mast">
  <strong><Box />Home</strong>
  <nav aria-label="Home sections">
    {#each views as page (page)}
      {@const Icon = icons[page]}
      <a href={'#' + page} aria-current={page === view ? 'page' : undefined} onclick={event => open(event,page)}>
        <Icon />{page[0].toUpperCase() + page.slice(1)}
      </a>
    {/each}
  </nav>
  <div class="status" role="group" aria-label="Home power and connection">
    <span title="Home consumption"><Zap />{watts ?? '—'} W</span>
    {#if litCount != null}
      <span class="lights" title="Mapped rooms with lights on"><Lightbulb />{litCount} on</span>
    {/if}
    <small class:offline={connection === 'Offline'} title={connection === 'Demo' ? 'Fixture simulation; no live home connection' : 'Home heartbeat: ' + connection}>{connection}</small>
  </div>
</header>

<style>
  .mast{display:grid;grid-template-columns:1fr auto 1fr;align-items:center;gap:10px;padding:0 3px 14px}
  strong,.status,span,nav,a{display:flex;align-items:center;gap:8px}
  .mast strong{font-size:23px;letter-spacing:-.055em}
  strong :global(svg){width:27px;height:27px}
  strong :global(svg),span :global(svg){color:var(--blue)}
  nav{padding:4px;gap:4px;border-radius:15px;background:#131e37}
  a{
    justify-content:center;min-height:36px;padding:0 16px;border-radius:11px;
    color:var(--sub);font-size:14px;font-weight:550;text-decoration:none
  }
  a :global(svg){width:16px;height:16px}
  a:hover{background:var(--tint)}
  a[aria-current]{background:#32517c;color:#d9ecff;box-shadow:inset 0 0 0 1px #ffffff12}
  .status{justify-self:end;justify-content:flex-end;flex-wrap:wrap;gap:5px 16px;color:var(--sub);font-size:14px}
  span{white-space:nowrap;gap:5px}
  .status small{background:var(--tint);padding:4px 10px;border-radius:20px}
  .status .offline{background:#4b3b34;color:#ffcf88}
  @container dashboard (width <= 955px) {
    .mast{grid-template-columns:auto 1fr auto}
    nav{justify-self:center}
    a{padding:0 9px}
    .status{column-gap:8px}
    .lights{display:none}
  }
  @container dashboard (width <= 715px) {
    .mast{grid-template-columns:auto 1fr;padding-bottom:10px}
    nav{grid-row:2;grid-column:1/-1;justify-self:stretch}
    a{flex:1;min-width:0;min-height:42px;font-size:13px}
    .lights{display:flex}
  }
  @container dashboard (width <= 525px) {
    .mast strong{font-size:20px;gap:5px}
    strong :global(svg){width:23px;height:23px}
    a{flex-direction:column;font-size:11px;padding:5px 0;gap:4px}
    .status,.status small{font-size:12px}
    .status small{padding:4px 8px}
  }
</style>
