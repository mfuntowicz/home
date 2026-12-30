// Open this isolated Vite page in a real browser. No test hooks are exposed in
// the dashboard or the offline artifact. Both gateways are in memory.
import {mount, tick, unmount} from 'svelte'
import App from '../src/App.svelte'
import {HomeSession} from '../src/lib/session/home.svelte.js'
import {createFixtureGateway} from '../src/lib/domain/fixtureGateway.js'
import {LEVEL_DEFS, ZONES_BY_LEVEL} from '../src/lib/domain/ids.js'
import {liveGateway} from './liveLayout.js'

const output = document.querySelector('output')
const target = document.querySelector('main')
const now = () => new Date('2026-12-22T14:45:00Z')
const live = new URLSearchParams(location.search).has('live')
if (live) output.style.display = 'none'
let gateway, session
const initialHash = location.hash
if (!live) history.replaceState(null,'','#climate')
let app
const one = selector => target.querySelector(selector)
const all = selector => Array.from(target.querySelectorAll(selector))
const frame = () => new Promise(resolve => requestAnimationFrame(resolve))
function check(condition,label) {
  if (!condition) throw new Error(label)
}
function intersects(a,b) {
  return a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom
}

const field = () => one('textarea[aria-label="Ask Janitor"]')
const log = () => one('[role="log"][aria-label="Janitor conversation"]')
const named = (name,selector = 'button') => all(selector).find(el => (el.ariaLabel || el.textContent.trim()) === name)
const nav = '[aria-label="Home sections"] :is(button,a)'
const key = (el,key,options) => el.dispatchEvent(new KeyboardEvent('keydown',{key,bubbles:true,cancelable:true,...options}))
const settle = async () => { await tick(); await frame() }

function checkJanitorLayout() {
  const card = log().closest('section').getBoundingClientRect()
  const form = field().form.getBoundingClientRect()
  check(form.left > card.left && form.right < card.right && form.top >= log().getBoundingClientRect().bottom &&
    form.bottom < card.bottom,'Janitor input sits inside the card below the conversation')
  if (!one('.house')) return
  const house = rect('.house'), activity = rect('aside')
  const gap = house.top - rect('.energyBlock').bottom
  const below = activity.left > house.left ? rect('.layout').bottom : activity.top
  check(gap > 0 && Math.abs(card.top - house.bottom - gap) < 1 && Math.abs(below - card.bottom - gap) < 1,
    'Janitor has the same gap above and below as the other cards')
}

function checkPage(name) {
  const current = all(nav).filter(el => el.ariaCurrent === 'page' || el.ariaPressed === 'true')
  check(location.hash === '#' + name.toLowerCase() && current.length === 1 && current[0] === named(name,nav),name + ' route and active navigation')
  check(field()?.checkVisibility() && log()?.checkVisibility() && named('Send')?.checkVisibility(),name + ' Janitor composer')
  checkJanitorLayout()
}

async function go(name) {
  const link = named(name,nav)
  check(link?.checkVisibility(),name + ' navigation available')
  link.click()
  await settle()
  checkPage(name)
}

async function draft(value) {
  field().focus()
  field().value = value
  field().dispatchEvent(new Event('input',{bubbles:true}))
  await tick()
}

async function ask(question) {
  await draft(question)
  check(!key(field(),'Enter'),'Enter sends rather than adding a newline')
  await settle()
  check(!field().value && log().textContent.includes(question),'Sent question in conversation')
}

async function checkConversation() {
  named('Add task').click()
  await tick()
  const task = one('input[aria-label="New task"]')
  task.focus()
  check(key(task,'/') && document.activeElement === task,'Slash leaves editable fields alone')
  named('Close task form').click()
  await tick()
  const trigger = named('Rotate right')
  trigger.focus()
  check(!key(trigger,'/'),'Slash consumes shortcut')
  await settle()
  check(document.activeElement === field(),'Slash focuses Janitor')
  const prompt = field().getBoundingClientRect()
  check(prompt.top >= 0 && prompt.bottom <= innerHeight,'Focused composer in viewport')
  const question = 'Which lights are on?'
  await draft(question)
  const before = log().textContent
  // Synthetic keyboard events have no native editing action. The browser
  // must be allowed to insert the newline and to finish IME composition.
  check(key(field(),'Enter',{shiftKey:true}) && key(field(),'Enter',{isComposing:true}),'Shift+Enter and IME keep native editing')
  await tick()
  check(field().value === question && log().textContent === before,'Editing does not send')
  await ask(question)
  const transcript = log().textContent
  const height = log().clientHeight
  named('Expand conversation').focus()
  named('Expand conversation').click()
  await settle()
  check(named('Restore conversation') && log().clientHeight > height,'Expand gives the transcript more reading space')
  checkJanitorLayout()
  key(document.activeElement,'Escape')
  await settle()
  check(named('Expand conversation') && [field(),named('Expand conversation')].includes(document.activeElement),'Escape restores the conversation and focus')

  const {angle,zoom} = session.ui.camera
  const interval = one('.bins [aria-pressed=true]').ariaLabel
  const forecast = one('.daystrip [aria-pressed=true]').dataset.date
  await go('Lights')
  named('Ground').click()
  await tick()
  check(named('Ground').ariaPressed === 'true' && named('Kitchen') && !named('Bathroom'),'Ground floor filters rooms')
  await go('Climate')
  await go('Network')
  check(log().textContent === transcript,'Conversation preserved across all views')
  const changed = new Promise(resolve => window.addEventListener('hashchange',resolve,{once:true}))
  location.hash = 'overview'
  await changed
  await settle()
  checkPage('Overview')
  check(one('[data-zone="ground.kitchen"]').ariaPressed === 'true' && session.ui.camera.angle === angle &&
    session.ui.camera.zoom === zoom,'Returning restores the inspected room and camera')
  check(one('.bins [aria-pressed=true]').ariaLabel === interval && one('.daystrip [aria-pressed=true]').dataset.date === forecast,
    'Returning restores forecast and energy selections')
  await go('Lights')
  check(named('Ground').ariaPressed === 'true' && !named('Bathroom'),'Floor filter survives navigation')
  named('Dining').click()
  await settle()
  checkPage('Overview')
  check(one('[data-zone="ground.dining"]').ariaPressed === 'true' && gateway.journal().length === 0,'Locate room inspects without issuing a command')
}

async function checkApproval() {
  const question = 'Turn on the kitchen lights'
  one('[data-zone="ground.kitchen"]').click()
  await tick()
  const toggle = () => named('Toggle light')
  if (toggle().ariaPressed === 'true') toggle().click()
  await settle()
  const baseline = gateway.journal().length
  check(toggle().ariaPressed === 'false','Start review with kitchen lights off')
  await ask(question)
  check(named('Confirm') && named('Cancel') && gateway.journal().length === baseline,'Review before dispatch')
  named('Cancel').click()
  await tick()
  check(!named('Confirm') && gateway.journal().length === baseline && toggle().ariaPressed === 'false','Cancel leaves the light untouched')

  await ask(question)
  const confirm = named('Confirm')
  check(confirm && gateway.journal().length === baseline,'New question requires fresh confirmation')
  await session.setBrightness('ground.kitchen',37)
  await tick()
  const concurrent = gateway.journal().length
  check(one('input[aria-label="Brightness"]').value === '37','Concurrent edit reached the inspector')
  confirm.click()
  await settle()
  check(gateway.journal().length === concurrent && one('input[aria-label="Brightness"]').value === '37' &&
    /changed|stale|expired|outdated|ask again/i.test(log().textContent),'Stale approval refused without overwriting the concurrent edit')

  toggle().click()
  await settle()
  const start = gateway.journal().length
  await ask(question)
  check(toggle().ariaPressed === 'false' && gateway.journal().length === start,'Asking alone never acts')
  named('Confirm').click()
  await settle()
  const writes = gateway.journal().slice(start).filter(event => event.kind === 'entity.reported')
  check(writes.length === 1 && writes[0].id === 'light.kitchen' && toggle().ariaPressed === 'true' &&
    !named('Confirm'),'One approved command updates the same kitchen control')
  const clear = named('Clear') ?? named('Clear conversation')
  clear.click()
  await settle()
  check(!log().textContent.includes(question) && document.activeElement === field(),'Clear resets conversation and returns focus')
}

async function checkDemo() {
  checkPage('Climate')
  await go('Overview')
  const energy = one('.energyBlock'), time = one('.timecard'), house = one('.house'), activity = one('aside')
  check(one('.timeRow time').textContent === '15:45' && one('.dial').ariaHidden === 'true','Paris clock and decorative dial')
  const second = all('.daystrip button')[1]
  second.focus()
  second.click()
  await tick()
  const details = one('.weatherDetail')
  check(details.textContent.includes('Showers') && details.textContent.includes('75%') && details.textContent.includes('18 km/h'), 'Second forecast detail')
  check(all('.daystrip [aria-pressed=true]').length === 1 && document.activeElement === second, 'Forecast selection and focus')
  check(one('.week [aria-pressed=true]').ariaLabel === 'Tue 22 December' && one('.energy small').textContent.includes('12:00'), 'Independent chart and agenda')
  second.click()
  await tick()
  one('.dayDetail button').focus()
  window.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape'}))
  await tick()
  await frame()
  check(!one('.dayDetail') && document.activeElement === second, 'Escape restores focus')
  const bins = all('.bins button')
  check(bins.length === 16 && bins.filter(b => b.tabIndex === 0).length === 1, 'Roving keyboard chart')
  bins[12].dispatchEvent(new KeyboardEvent('keydown',{key:'Home',bubbles:true}))
  await tick()
  check(document.activeElement === bins[0] && bins[0].ariaPressed === 'true', 'Home selects and focuses the first interval')
  const notices = all('.notice button')
  notices[0].click()
  await tick()
  check(one('.notice button') === notices[1] && document.activeElement === notices[1], 'Dismiss preserves keyed successor and focus')
  const task = one('.task input')
  task.focus()
  task.click()
  await tick()
  check(task.checked && document.activeElement === task && one('.task input') === task, 'Task updates in place')
  for (const [i,level] of LEVEL_DEFS.entries()) {
    all('.levels button')[i].click()
    await tick()
    const ids = ZONES_BY_LEVEL[level.id]
    check(all('.pin').length === ids.length, level.label + ' pin count')
    for (const id of ids) {
      const button = one(`[data-zone="${id}"]`)
      check(button.ariaLabel.includes(session.domain.zones[id].displayName),id + ' accessible name')
      button.click()
      await tick()
      check(button.ariaPressed === 'true' && one('.picker select').value === id, id + ' selects by stable ID')
    }
  }
  session.selectLevel('ground')
  session.selectTool('lights')
  session.dragCamera({startX:10,clientX:130})
  session.inspectZone('ground.kitchen')
  await tick()
  check(session.ui.tool === 'inspect' && gateway.journal().length === 0,'No command from browsing, camera or surface inspection')
  const oldAngle = session.ui.camera.angle
  named('Rotate right').click()
  named('Zoom in').click()
  await tick()
  check(session.ui.camera.angle !== oldAngle && session.ui.camera.zoom > 1,'Rotate and zoom controls')
  named('Fit view').click()
  await tick()
  check(session.ui.camera.zoom === 1,'Fit resets zoom')
  for (const width of [320,390,525,560,715,716,760,900,901,960,1187,1440]) {
    target.style.width = width + 'px'
    await frame()
    await frame()
    const container = one('.layout').getBoundingClientRect().width
    const [e,t,h,a,j] = [energy,time,house,activity,log()].map(el => el.getBoundingClientRect())
    check(target.scrollWidth <= width, width + ' px horizontal overflow')
    check(container <= 715 ? t.top < e.top && e.top < h.top && h.bottom <= j.top && j.bottom <= a.top :
      e.left < t.left && e.top === t.top && h.left < a.left && Math.max(h.bottom,a.bottom) <= j.top, width + ' px card order')
    checkJanitorLayout()
    check(!intersects(one('.rotate').getBoundingClientRect(),one('.tabs').getBoundingClientRect()),width + ' px camera overlap')
    check(all('.daystrip button').every(button => button.offsetTop === second.offsetTop),width + ' px forecast row')
    const pins = all('.pin').map(pin => pin.getBoundingClientRect())
    for (const [i,pin] of pins.entries()) {
      check(pin.width >= 44 && pin.height >= 44 && !pins.slice(i+1).some(other => intersects(pin,other)),width + ' px pin hit areas')
    }
  }
  target.style.removeProperty('width')
  named('Zoom in').click()
  await settle()
  await checkConversation()
  await checkApproval()
  output.textContent = 'Passed: responsive layout, keyed controls, forecast, clock, chart keyboard access, 14 pins, routes and Janitor approvals.'
}

function rect(selector) {
  const el = one(selector)
  const box = el?.getBoundingClientRect()
  check(box?.width && box.height && el.checkVisibility({visibilityProperty:true,opacityProperty:true}), selector + ' visible')
  return box
}

function checkPanels(panels) {
  const width = document.documentElement.clientWidth
  const boxes = panels.map(rect)
  check(target.scrollWidth <= width,'No horizontal overflow')
  for (const [i,box] of boxes.entries()) {
    check(box.left >= 0 && box.right <= width, panels[i] + ' fits horizontally')
    check(!boxes.slice(i+1).some(other => intersects(box,other)), panels[i] + ' does not overlap another panel')
  }
}

function checkOverview() {
  check(all('.daystrip button[data-date]').length === 5, 'Five forecast days loaded')
  check(!one('.dnsChart,.readings') && !/Earlier updates|Rev\. 1|Room sensor 8/.test(target.textContent),
    'Raw activity, device inventory, revision and DNS chart stay off Overview')
  check(!one('[aria-label="Home scenes"],footer'), 'No live scene footer')
  checkJanitorLayout()
  rect('.liveChart button')
  const canvas = rect('.house canvas')
  check(Math.abs(canvas.width / canvas.height - 1.23) < 0.01, 'House aspect ratio')
  check(!intersects(rect('.model'),rect('.rotate')), 'Camera controls leave all projected pins reachable')
  const house = one('.house')
  check(house.scrollWidth <= house.clientWidth && house.scrollHeight <= house.clientHeight, 'No clipped house')
  checkPanels(['.energyBlock','.timecard','aside','.stage','.tools','[role="log"]'])
  const activity = rect('aside'), conversation = rect('[role="log"]')
  if (rect('.house').left < activity.left) {
    check(activity.bottom <= conversation.top,'Activity beside house, above conversation')
  } else {
    check(conversation.bottom <= activity.top,'Activity follows Janitor on phones')
  }
}

function checkNetwork() {
  check(!one('.liveChart,canvas') && !/By device|% cached|12 ms|sample data/i.test(target.textContent),
    'Live Network has no demo host counts or invented latency')
  const style = getComputedStyle(one('.villa'))
  const compact = one('.villa').clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight) <= 900
  check(!!one('select[aria-label="DNS interval"]')?.checkVisibility() === compact, 'DNS time picker only on compact layouts')
  const served = rect('.dnsChart button .served'), blocked = rect('.dnsChart button .blocked')
  check(served.bottom <= blocked.top + 1, 'Served above and blocked below zero')
  check(all('.dns .stat strong').map(el => el.textContent).join('/') === '6,000/4,500/1,200' &&
    one('.dns .stat.blocked small')?.textContent === '20% blocked', 'DNS totals and blocked share')
  checkPanels(['.dnsChart','.dns .stat.queries','.dns .stat.served','.dns .stat.blocked','[role="log"]'])
}

async function checkMeter() {
  const watts = () => all('[aria-label="Current power in watts"] strong').map(el => el.textContent.trim()).join('/')
  const legend = () => all('.energyBlock .labels .tag b').map(el => el.textContent.trim()).join('/')
  const totals = '12.96 kWh/5.76 kWh/0 Wh'
  const power = '780 W/540 W/240 W/0 W'
  const [hour,quarter] = all('[aria-label="Energy bar duration"] button')
  check(hour.ariaPressed === 'true' && all('.liveChart button').length === 24 && legend() === totals && watts() === power,
    '24 hourly intervals with measured energy and four current watt cards')
  quarter.click()
  await tick()
  check(quarter.ariaPressed === 'true' && all('.liveChart button').length === 96 && legend() === totals,'Quarter-hour resolution preserves totals')
  const bar = one('.liveChart button')
  bar.click()
  await tick()
  check(bar.ariaPressed === 'true' && legend() === '135 Wh/60 Wh/0 Wh' && watts() === power,
    'Selecting a quarter-hour changes only the energy legend')
  bar.click()
  await tick()
  check(bar.ariaPressed === 'false' && legend() === totals && watts() === power,'Deselect restores 24 h totals without changing current power')
}

async function checkPendingApproval() {
  const {proposal,submissions,lookups,result} = gateway
  await go('Lights')
  await ask('Dim the kitchen to 55%')
  const confirm = named('Confirm')
  check(confirm && !submissions.length && log().textContent.includes('37') && log().textContent.includes('55'),
    'Live review shows prior and requested levels before submission')
  confirm.click()
  confirm.click()
  await settle()
  check(submissions.length === 1 && submissions[0] === proposal.command_id && !named('Confirm') &&
    /pending|awaiting/i.test(log().textContent) && !/confirmed/i.test(log().textContent),
    'Double click submits only once; a receipt is not a device confirmation')
  gateway.disconnect()
  await tick()
  await session.refresh()
  result.resolve('confirmed')
  const deadline = AbortSignal.timeout(6000)
  while (!/confirmed/i.test(log().textContent) && !deadline.aborted) await frame()
  check(/confirmed/i.test(log().textContent) && submissions.length === 1 && lookups.length &&
    lookups.every(id => id === proposal.command_id),'Reconcile the submitted ID after a gap without repeating the action')
  check(!session.domain.writable && session.domain.entities['light.kitchen'].reported.value.brightnessPct === 37,
    'Even confirmation cannot fabricate a physical reading or grant live control')
}

async function checkDelayedDenial() {
  const {delayed,next,denial,submissions} = gateway
  const before = submissions.length
  await ask('Set the kitchen to 45%')
  named('Confirm').click()
  await settle()
  const previous = log().querySelector('.exchange:last-child')
  check(/pending|awaiting/i.test(previous.textContent) && submissions[before] === delayed.command_id,
    'Kitchen submission is still awaiting a response')
  await ask('Dim the living room to 60%')
  const current = log().querySelector('.exchange:last-child')
  const canReview = () => current.querySelector('.review')?.textContent.includes(next.name) &&
    named('Confirm')?.matches(':enabled') && named('Cancel')?.matches(':enabled')
  check(canReview(),'A different light can be reviewed while the kitchen command is pending')
  denial.reject(Object.assign(new Error('denied'),{status:403}))
  await settle()
  check(/access denied/i.test(previous.querySelector('[role="status"]')?.textContent) && canReview(),
    'A late 403 finishes only the kitchen command and leaves the living room review active')
  named('Cancel').click()
  await settle()
  check(/cancelled/i.test(current.textContent) && !named('Confirm') && submissions.length === before + 1,
    'The newer review remains cancellable without submitting it or retrying the denied command')
}

async function checkReadingPosition(reply) {
  const reader = log()
  const limit = () => reader.scrollHeight - reader.clientHeight
  const start = () => Math.min(limit(),reply.getBoundingClientRect().top - reader.getBoundingClientRect().top + reader.scrollTop)
  const at = top => Math.abs(reader.scrollTop - top) <= 1
  async function toggle(action) {
    named(action + ' conversation').click()
    await settle()
    await frame() // Allow ResizeObserver placement and the resulting scroll event.
  }

  await frame()
  const initial = reader.scrollTop, collapsedLimit = limit()
  check(at(start()) && collapsedLimit > initial + 2,'Long answer has room to scroll past its reading start')
  reader.scrollTop = (initial + collapsedLimit) / 2
  await frame()
  check(!at(initial),'Reader moved away from the first line')
  reader.scrollTop = initial
  await frame()
  check(at(start()),'Reader returned to the first line')
  await toggle('Expand')
  const expandedLimit = limit()
  check(at(start()),'Expansion follows the answer start, not a previously visited offset')
  await toggle('Restore')
  check(at(initial),'Restore keeps the reader at the first line')

  // Pick an interior offset that only fits while the log is collapsed.
  const manual = (Math.max(initial,expandedLimit) + collapsedLimit) / 2
  reader.scrollTop = manual
  await frame()
  check(at(manual) && reader.scrollTop > expandedLimit + 1,'Reader chose an offset beyond the expanded scroll range')
  await toggle('Expand')
  check(at(expandedLimit) && !at(manual),'Expansion temporarily clamps the manual offset')
  await toggle('Restore')
  check(at(manual),'Restore recovers the manual offset rather than the temporary clamp')
}

async function checkLive() {
  if (initialHash && initialHash !== '#overview') await go('Overview')
  checkOverview()
  check(!/Solar array (?:· Controls|selected)/.test(target.textContent),'No solar controls footer or startup announcement')
  const inspect = named('Inspect', '.tools button')
  const zone = one('select[aria-label="Selected zone"]')
  inspect.click()
  await tick()
  check(zone.checkVisibility() && zone.value === 'outside.solar' && inspect.ariaExpanded === 'true','Inspect opens solar details')
  named('Humidity', '.tools button').click()
  await tick()
  inspect.click()
  await tick()
  check(!zone.checkVisibility() && inspect.ariaExpanded === 'false','Inspect collapses open details even from another pin mode')
  const energyHeight = rect('.energyBlock').height, plotHeight = rect('.liveChart').height
  await checkMeter()
  window.scrollTo(0,Math.min(96,document.documentElement.scrollHeight-innerHeight))
  await frame()
  const overviewScroll = window.scrollY
  checkJanitorLayout()
  await go('Network')
  const readings = one('.readings')
  const details = readings?.closest('details')
  if (details && !details.open) details.querySelector('summary').click()
  await settle()
  rect('.readings strong')
  check(readings.textContent.includes('Room sensor 8') && readings.textContent.includes('20.7 °C') &&
    readings.textContent.includes('14:46:00'),'Last projected device and oldest of 60 activity records remain reachable')
  const [hour,quarter] = all('[aria-label="DNS bar duration"] button')
  for (const [button,minutes] of [[quarter,15],[hour,60]]) {
    button.click()
    await tick()
    check(button.ariaPressed === 'true' && one('.dnsChart button').ariaLabel.includes(`of ${minutes} min`),'DNS resolution ' + minutes)
    checkNetwork()
  }
  check(plotHeight > rect('.dnsChart').height,'Energy plot has more height than DNS')
  if (innerWidth >= 1100 && innerHeight >= 900)
    check(rect('.dns').height < energyHeight,'DNS summary is shorter than Energy')

  const question = 'How many DNS queries\nwere blocked?'
  await ask(question)
  check(gateway.questions.length === 1 && gateway.questions[0].view === 'network' && gateway.questions[0].question === question,
    'One multiline ask uses the current section')
  const answer = '<b>DNS report</b>'
  check(log().textContent.includes(answer) && log().textContent.includes('out of 360 queries.') && !named('Confirm'),
    'Live deltas stay plain text, separate from actions')
  const nodes = document.createTreeWalker(log(),NodeFilter.SHOW_TEXT)
  let node
  while ((node = nodes.nextNode()) && !node.data.includes(answer)) {}
  const range = document.createRange()
  range.setStart(node,node.data.indexOf(answer))
  range.setEnd(node,node.data.indexOf(answer)+answer.length)
  const firstLine = range.getBoundingClientRect(), viewport = log().getBoundingClientRect()
  check(log().scrollHeight > log().clientHeight && firstLine.top >= viewport.top-1 && firstLine.bottom <= viewport.bottom,
    'A long streamed answer opens at the first line, not at the tail')
  await checkReadingPosition(node.parentElement.closest('.reply'))
  await go('Overview')
  check(Math.abs(window.scrollY-overviewScroll) <= 1,'Overview restores its scroll position')
  check(log().textContent.includes(answer) && all('.liveChart button').length === 96,'Transcript and Energy resolution survive navigation')
  await draft('Check the meter')
  check(!named('Send').disabled,'Connected Janitor accepts a new question')
  gateway.disconnect()
  await tick()
  check(field().disabled && named('Send').disabled,'Going offline disables a composed question')
  named('Send').click()
  const alerts = all('aside :is(a,button)').filter(el => /network/i.test(el.ariaLabel || el.textContent))
  check(alerts.length === 1,'One actionable outage links to Network')
  alerts[0].click()
  await settle()
  checkPage('Network')
  check(!one('.dnsChart') && field().disabled && gateway.questions.length === 1,'No cached DNS chart or queued offline question')
  await session.refresh()
  await settle()
  check(!field().disabled && gateway.questions.length === 1,'Live composer recovers without replay')
  await checkPendingApproval()
  await checkDelayedDenial()
  await go('Overview')
}

function failed(error) {
  output.style.removeProperty('display')
  output.textContent = 'Failed: ' + error.message
}

function resize() {
  try {
    if (one('.liveChart')) checkOverview()
    else if (one('.dnsChart')) checkNetwork()
    output.textContent = `Passed: live telemetry, Janitor and layout at ${innerWidth} × ${innerHeight}.`
  } catch (error) {
    failed(error)
    throw error
  }
}

async function run() {
  try {
    gateway = live ? liveGateway(now) : createFixtureGateway({now:now(),clock:() => 0})
    session = new HomeSession({gateway,now:now()})
    app = mount(App,{target,props:{session,now}})
    await document.fonts.ready
    await settle()
    if (live) {
      await checkLive()
      resize()
      window.addEventListener('resize',resize)
    } else await checkDemo()
  } catch (error) {
    failed(error)
    throw error
  } finally {
    if (!live) {
      if (app) await unmount(app)
      target.style.removeProperty('width')
      history.replaceState(null,'',location.pathname + location.search + initialHash)
    }
  }
}

await run()
