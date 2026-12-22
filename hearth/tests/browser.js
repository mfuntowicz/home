// Open this isolated Vite page in a real browser. No test hooks are exposed in
// the dashboard or the offline artifact. Every mutation uses the demo gateway.
import {mount, tick, unmount} from 'svelte'
import App from '../src/App.svelte'
import {HomeSession} from '../src/lib/session/home.svelte.js'
import {createFixtureGateway} from '../src/lib/domain/fixtureGateway.js'
import {LEVEL_DEFS, ZONES_BY_LEVEL} from '../src/lib/domain/ids.js'

const output = document.querySelector('output')
const target = document.querySelector('main')
const now = () => new Date('2026-12-22T14:45:00Z')
const gateway = createFixtureGateway({now:now(),clock:() => 0})
const session = new HomeSession({gateway,now:now()})
const app = mount(App,{target,props:{session,now}})
const one = selector => target.querySelector(selector)
const all = selector => Array.from(target.querySelectorAll(selector))
const frame = () => new Promise(resolve => requestAnimationFrame(resolve))
function check(condition,label) {
  if (!condition) throw new Error(label)
}
function intersects(a,b) {
  return a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom
}

try {
  await tick()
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
  for (const width of [320,390,525,560,715,716,760,900,901,960,1187,1440]) {
    target.style.width = width + 'px'
    await frame()
    await frame()
    const container = one('.layout').getBoundingClientRect().width
    const [e,t,h,a] = [energy,time,house,activity].map(el => el.getBoundingClientRect())
    check(target.scrollWidth <= width, width + ' px horizontal overflow')
    check(container <= 715 ? t.top < e.top && e.top < h.top && h.top < a.top : e.left < t.left && e.top === t.top && h.left < a.left, width + ' px card order')
    check(!intersects(one('.rotate').getBoundingClientRect(),one('.tabs').getBoundingClientRect()),width + ' px camera overlap')
    check(all('.daystrip button').every(button => button.offsetTop === second.offsetTop),width + ' px forecast row')
    const pins = all('.pin').map(pin => pin.getBoundingClientRect())
    for (const [i,pin] of pins.entries()) {
      check(pin.width >= 44 && pin.height >= 44 && !pins.slice(i+1).some(other => intersects(pin,other)),width + ' px pin hit areas')
    }
  }
  output.textContent = 'Passed: responsive layout, keyed controls, forecast, clock, chart keyboard access, 14 pins and command isolation.'
} catch (error) {
  output.textContent = 'Failed: ' + error.message
  throw error
} finally {
  await unmount(app)
  target.style.removeProperty('width')
}
