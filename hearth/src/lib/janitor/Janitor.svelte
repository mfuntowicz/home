<script>
  import {onDestroy, onMount, tick, untrack} from 'svelte'
  import {ArrowUp, ArrowUpRight, Maximize2, Minimize2, Sparkles} from '@lucide/svelte'
  import {JanitorSession} from './session.svelte.js'
  import {readingOffset} from './reading.js'

  let {session, view, onNavigate} = $props()
  const chat = untrack(() => new JanitorSession(session))
  onDestroy(() => chat.destroy())

  const sections = {overview:'Overview', lights:'Lights', climate:'Climate', network:'Network'}
  const id = $props.id()
  let expanded = $state(false)
  let draft = $state('')
  let panel, dock, field, expandButton, log, thread
  const question = $derived(draft.trim())
  const error = $derived(inputError(question))
  const status = $derived(!chat.available ? (session.connectionLabel === 'Live' ? 'Unavailable' : session.connectionLabel)
    : chat.busy ? 'Responding…' : session.gateway.kind === 'fixture' ? 'Demo assistant' : 'On device')
  const toggleLabel = $derived(expanded ? 'Restore conversation' : 'Expand conversation')

  function inputError(text) {
    if (text.startsWith('/')) return 'Ask a question without a slash command.'
    // The limit counts Unicode characters, not the textarea's UTF-16 code units.
    if (text.length > 400) {
      let count = 0
      for (const _ of text) if (++count > 400) return 'Use 400 characters or fewer.'
    }
    return ''
  }

  function reading(value, unit) {
    if (typeof value === 'boolean') return value ? 'On' : 'Off'
    if (unit === 'tenths_c') return (value / 10).toFixed(1) + ' °C'
    if (unit === 'percent') return value + '%'
    if (unit === 'symbol') return value.replaceAll('_', ' ')
    return value + ' ' + unit
  }

  function expiry(at) {
    return new Date(at).toLocaleTimeString('en-GB', {timeZone:'Europe/Paris', timeZoneName:'short'})
  }

  function reveal() {
    panel?.scrollIntoView({block:'end', inline:'nearest', behavior:'instant'})
  }

  // Keep the reader's chosen offset through temporary viewport clamps. Only
  // scrolling back to the latest reply's reading start resumes following it.
  let readerTop = null, placedTop = 0, answerTop = 0
  function rememberPosition() {
    const top = log.scrollTop
    const limit = log.scrollHeight - log.clientHeight
    if (Math.abs(top - Math.min(placedTop, limit)) <= 1) return
    placedTop = top
    readerTop = Math.abs(top - Math.min(answerTop, limit)) <= 1 ? null : top
  }

  function positionAnswer() {
    const reply = thread.lastElementChild?.querySelector('.reply')
    if (!reply) return
    answerTop = reply.getBoundingClientRect().top - log.getBoundingClientRect().top + log.scrollTop
    placedTop = readingOffset(readerTop ?? answerTop, log.scrollHeight, log.clientHeight)
    if (Math.abs(log.scrollTop - placedTop) > 0.5) log.scrollTop = placedTop
  }

  $effect(() => {
    if (chat.entries.length && !chat.busy) positionAnswer()
  })

  onMount(() => {
    const sizes = new ResizeObserver(positionAnswer)
    sizes.observe(thread)
    sizes.observe(log)

    // Mobile keyboards can shrink and pan the visual viewport without resizing
    // the layout viewport. Reserve the obscured area after the final dashboard card.
    const root = panel.closest('.villa')
    const viewport = window.visualViewport
    function fitDock(event) {
      const height = viewport?.height ?? window.innerHeight
      const inset = Math.max(0, window.innerHeight - height - (viewport?.offsetTop ?? 0))
      const size = dock.offsetHeight
      dock.style.bottom = inset + 'px'
      root.style.setProperty('--janitor-dock-height', size + inset + 'px')
      panel.style.setProperty('--reading-room', height - size - 12 + 'px')
      if (event?.type !== 'scroll' && document.activeElement === field) reveal()
    }
    const composer = new ResizeObserver(fitDock)
    composer.observe(dock)
    viewport?.addEventListener('resize', fitDock)
    viewport?.addEventListener('scroll', fitDock)
    fitDock()
    return () => {
      sizes.disconnect()
      composer.disconnect()
      viewport?.removeEventListener('resize', fitDock)
      viewport?.removeEventListener('scroll', fitDock)
      root.style.removeProperty('--janitor-dock-height')
    }
  })

  async function toggleReading() {
    expanded = !expanded
    await tick()
    expandButton?.focus({preventScroll:true})
    reveal()
  }

  function focusComposer() {
    if (chat.available) field.focus({preventScroll:true})
    else expandButton.focus({preventScroll:true})
  }

  function send(text) {
    if (!chat.available || chat.busy || !text || inputError(text)) return
    readerTop = null
    draft = ''
    void chat.send(text, view)
    focusComposer()
    tick().then(reveal)
  }

  function shortcuts(event) {
    if (event.defaultPrevented || event.isComposing || event.keyCode === 229) return
    if (event.key === 'Escape') {
      if (expanded) {
        event.preventDefault()
        void toggleReading()
      } else if (event.target === field) field.blur()
      return
    }
    if (event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey || !chat.available) return
    const target = event.composedPath()[0]
    if (target.isContentEditable || target.closest?.('input,textarea,select,[role="textbox"]')) return
    event.preventDefault()
    focusComposer()
  }

  function enter(event) {
    if (event.key !== 'Enter' || event.shiftKey || event.isComposing || event.keyCode === 229) return
    event.preventDefault()
    if (!event.repeat) send(question)
  }
</script>

<svelte:window onkeydown={shortcuts} />

<section class={['conversation', {expanded, answered:chat.entries.length > 0}]} aria-labelledby="{id}-title" bind:this={panel}>
  <div class="chatHeading">
    <h2 id="{id}-title"><Sparkles />Janitor <small role="status">{status}</small></h2>
    <div class="actions">
      {#if chat.entries.length}
        <button onclick={() => { chat.clear(); draft = ''; focusComposer() }}>Clear</button>
      {/if}
      <button bind:this={expandButton} aria-label={toggleLabel} title={toggleLabel} aria-expanded={expanded}
        aria-controls="{id}-log" onclick={toggleReading}>
        {#if expanded}<Minimize2 />{:else}<Maximize2 />{/if}
      </button>
    </div>
  </div>
  <div class="reader">
    <!-- svelte-ignore a11y_no_noninteractive_tabindex (The independently scrolling log supports Page Up and Page Down.) -->
    <div class="log" id="{id}-log" role="log" aria-label="Janitor conversation" aria-busy={chat.busy}
      tabindex="0" bind:this={log} onscroll={rememberPosition}>
      <div class="thread" bind:this={thread}>
        {#each chat.entries as entry (entry.id)}
          <div class="exchange">
            <div class="bubble" dir="auto">{entry.prompt}</div>
            <div class="reply">
              <Sparkles />
              <div>
                {#if entry.text}<p dir="auto">{entry.text}</p>{/if}
                {#if entry.proposal}
                  {@const proposal = entry.proposal}
                  <div class="review">
                    <div id={entry.outcome ? undefined : id + '-review'}>
                      <strong><bdi>{proposal.name}</bdi></strong> · {proposal.kind.replaceAll('_', ' ')}
                      <div>From <bdi>{reading(proposal.old_value, proposal.unit)}</bdi> to
                        <strong><bdi>{reading(proposal.value, proposal.unit)}</bdi></strong></div>
                      {#if !entry.outcome}<small>Expires at {expiry(proposal.expires_utc_ms)}</small>{/if}
                    </div>
                    {#if !entry.outcome}
                      <div class="actions">
                        <button class="confirm" aria-describedby="{id}-review" disabled={!chat.available || chat.busy}
                          onclick={() => { chat.confirm(entry); log.focus({preventScroll:true}) }}>Confirm</button>
                        <button onclick={() => { chat.cancel(entry); log.focus({preventScroll:true}) }}>Cancel</button>
                      </div>
                    {/if}
                  </div>
                {/if}
                {#if entry.outcome}<strong class="outcome" role="status">{entry.outcome}</strong>{/if}
                {#if entry.view}
                  <button class="jump" onclick={() => { expanded = false; onNavigate(entry.view) }}>
                    Open {sections[entry.view]} <ArrowUpRight />
                  </button>
                {/if}
              </div>
            </div>
          </div>
        {:else}
          <div class="intro">
            <p>{chat.summary(view)}</p>
            {#if chat.available}
              <div class="prompts">
                {#each chat.prompts(view) as prompt (prompt)}
                  <button onclick={() => send(prompt)}>{prompt}</button>
                {/each}
              </div>
            {/if}
          </div>
        {/each}
      </div>
    </div>
  </div>
  <div class="dock" bind:this={dock}>
    {#if error}<div class="error" role="status" id="{id}-error">{error}</div>{/if}
    <form class="composer" onsubmit={event => { event.preventDefault(); send(question) }}>
      <Sparkles />
      <textarea rows="1" bind:this={field} bind:value={draft} aria-label="Ask Janitor" aria-keyshortcuts="/"
        aria-invalid={!!error} aria-describedby={error ? id + '-error' : undefined}
        maxlength="800" autocomplete="off" enterkeyhint="send" disabled={!chat.available}
        placeholder={!chat.available ? 'Janitor · ' + status : 'Ask Janitor about ' + (view === 'overview' ? 'your home' : view) + '…'}
        onfocus={reveal} onkeydown={enter}></textarea>
      {#if chat.busy}
        <button type="button" class="stop" onclick={() => { chat.stop(); focusComposer() }}>Stop</button>
      {:else if !draft && chat.available}
        <button type="button" class="shortcut" aria-label="Focus Janitor" onclick={focusComposer}>/</button>
      {/if}
      <button class="send" type="submit" disabled={!question || !!error || !chat.available || chat.busy} aria-label="Send"><ArrowUp /></button>
    </form>
  </div>
</section>

<style>
  .conversation{
    display:flex;flex-direction:column;flex:1 0 auto;min-width:0;min-height:min(190px,56dvh);
    color:#eff5ff;background:linear-gradient(112deg,#1d304e,#16243e 55%,#1b2846);
    box-shadow:inset 0 0 0 1px #3c5378;border-radius:18px;
    scroll-margin-bottom:var(--janitor-dock-height,84px)
  }
  .conversation.answered{min-height:min(65dvh,clamp(246px,25dvh,400px))}
  .chatHeading{display:flex;align-items:center;justify-content:space-between;padding:9px 16px 3px;gap:6px}
  .chatHeading h2{color:#d7eaff;gap:10px;font-size:17px;flex-wrap:wrap}
  .chatHeading h2 :global(svg),.composer> :global(svg),.reply> :global(svg){color:#aaceff;width:20px;height:20px;flex:none}
  .actions,.prompts{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
  .conversation button{min-height:40px;padding:0 10px;font-size:13px;color:var(--blue)}
  .chatHeading .actions{flex:none;color:var(--sub)}
  .reader{flex:1;position:relative;min-width:0}
  .log{position:absolute;inset:0;overflow:auto;scrollbar-color:#506889 transparent;scrollbar-width:thin;padding:0 20px 4px;overflow-anchor:none;border-radius:0 0 18px 18px}
  .answered .log{overscroll-behavior:contain}
  .log:focus-visible{outline:2px solid #82b8f5;outline-offset:-3px}
  .thread,.intro{display:flex;flex-direction:column;min-height:100%}
  .intro{flex:1;justify-content:center;gap:14px;padding:7px 0 12px}
  .intro p,.reply p{font-size:clamp(16px,1.35cqw,18px);color:#eff5ff;line-height:1.55;max-width:83ch;overflow-wrap:anywhere;white-space:pre-wrap}
  .prompts button{background:#263b5d;border:1px solid #3c547b;border-radius:22px;padding:6px 14px;line-height:1.4}
  .exchange{overflow-wrap:anywhere;padding:8px 0 12px}
  .exchange+.exchange{border-top:1px solid #ffffff13;padding-top:16px}
  .bubble{margin:0 0 12px auto;width:fit-content;max-width:min(86%,80ch);border-radius:17px 17px 4px 17px;background:#32547e;padding:8px 15px;white-space:pre-wrap;font-size:15px;line-height:1.45}
  .reply{display:flex;gap:11px;align-items:flex-start;line-height:1.6}
  .reply> :global(svg){margin-top:3px}
  .reply>div{min-width:0}
  .review{width:fit-content;margin-top:8px;padding:10px 14px;background:#13223b;border:1px solid #4d6c95;border-radius:13px}
  .review .actions,.outcome{margin-top:8px}
  .outcome{display:block;color:#ffda9d;font-size:14px}
  .review .confirm{background:#b3daff;color:#101f39;padding:0 15px}
  .reply .jump{padding-left:0}
  .jump :global(svg){width:15px;height:15px}
  .dock{position:fixed;bottom:0;inset-inline:auto;justify-self:start;z-index:10;width:100cqw;padding:10px 0 max(12px,env(safe-area-inset-bottom));background:linear-gradient(transparent,#0b132b 52%)}
  .error{background:#3f2a30;color:#ffcfb6;border-radius:12px;padding:8px 14px;margin-bottom:4px;font-size:14px}
  .composer{
    display:flex;align-items:center;padding:9px 14px;margin:0;gap:12px;
    background:#203452;box-shadow:0 2px 14px #050c1f40;
    border:1px solid #4d6c95;border-radius:15px
  }
  .composer:focus-within{border-color:#9acbff;box-shadow:0 0 0 2px #87b9f438,0 5px 24px #030c2355}
  .composer textarea{field-sizing:content;min-height:24px;max-height:min(108px,18dvh);font:inherit;font-size:16px;line-height:1.5;resize:none;flex:1;min-width:0;border:0;outline:none;padding:0;background:transparent;color:#fff}
  .composer textarea::placeholder{color:#bfd1e8}
  .composer .send{background:#add7ff;color:#10203a;width:42px;height:42px;border-radius:50%;flex:none}
  .composer .send:disabled{opacity:.6}
  .composer .shortcut{font-size:13px;padding:0;min-width:28px;min-height:28px;color:var(--sub);border:1px solid #58749b;border-radius:7px}
  @container dashboard (max-width:715px){
    .conversation{min-height:min(220px,58dvh)}
    .conversation.answered{min-height:min(60dvh,340px)}
    .conversation button{min-height:44px}
    .chatHeading{padding:7px 9px 3px 14px}
    .chatHeading h2{font-size:15px;gap:6px}
    .log{padding:0 13px 4px}
    .intro{gap:10px}
    .prompts{overflow-x:auto;flex-wrap:nowrap;scrollbar-width:thin;padding:5px}
    .prompts button{white-space:nowrap;flex:none}
    .composer{padding:7px 10px;gap:8px}
    .composer .send{width:44px}
    .composer .shortcut{display:none}
    .reply{gap:8px}
    .reply> :global(svg){width:16px}
  }
  @container dashboard (max-width:425px){
    .chatHeading small{width:100%;font-size:12px}
    .composer> :global(svg){display:none}
    .composer{padding-left:14px}
  }
  .conversation.expanded{min-height:max(150px,var(--reading-room,calc(100dvh - 96px)))}
</style>
