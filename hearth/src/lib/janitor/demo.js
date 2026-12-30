import {demoNetwork} from '../domain/demoNetwork.js'
import {entitiesForZone, solarForZone} from '../domain/viewModel.js'

export const demoPrompts = {
  overview:['How much solar are we using?', 'Which lights are on?', 'Set living room to 20°C'],
  lights:['Which lights are on?', 'Turn on the kitchen lights', 'Turn off the living room lights'],
  climate:['Which rooms are heating?', 'Set living room to 20°C', 'How warm is CH2?'],
  network:['How many DNS queries were blocked?', 'Which device had the most blocks?']
}

function power(home) {
  const load = home.watts
  const solar = solarForZone(home.domain).watts
  const use = `Your home is using ${load} W.`
  if (solar === null) return `${use} Solar generation is unavailable.`
  const balance = load > solar ? `The grid supplies the remaining ${load - solar} W.` :
    load < solar ? `You’re exporting ${solar - load} W.` : 'Solar covers your current use exactly.'
  return `${use} Solar is generating ${solar} W. ${balance}`
}

function dns() {
  const {blocked, queries} = demoNetwork
  return `DNS blocked ${blocked} of ${queries.toLocaleString('en-US')} requests in the past 24 hours.`
}

function rooms(domain, kind) {
  const result = []
  for (const zone of Object.values(domain.zones)) {
    const entity = entitiesForZone(domain, zone.id)[kind]
    if (entity) result.push({name:zone.displayName, value:entity.reported.quality === 'ok' ? entity.reported.value : null})
  }
  return result
}

function lights(domain, detail) {
  const reports = rooms(domain, 'light')
  const lit = reports.filter(room => room.value?.brightnessPct > 0)
  const partial = !reports.length || reports.some(room => !room.value)
  if (!lit.length) return partial ? 'No lights are reporting on. Some readings are unavailable.' : 'All the lights are off.'
  const count = `${lit.length} ${lit.length === 1 ? 'light is' : 'lights are'} on`
  return detail ? `${count} · ${lit.map(room => room.name).join(', ')}.` : `${count}. I can check a room or switch a light for you.`
}

function climate(domain, question) {
  const reports = rooms(domain, 'climate')
  if (question) {
    const room = reports.find(({name}) => question.includes(name.toLowerCase()))
    if (room) {
      const {name, value} = room
      if (!value) return `The climate reading for ${name} is unavailable.`
      const measured = value.measuredC == null ? 'No temperature reading.' : `${name} is ${value.measuredC}°C.`
      return `${measured} Mode is ${value.mode} with a target of ${value.targetC}°C.`
    }
  }
  const active = reports.filter(room => room.value && room.value.mode !== 'off')
  if (!active.length) return !reports.length || reports.some(room => !room.value)
    ? 'No active climate units reported. Some readings are unavailable.' : 'All climate units are off.'
  if (!question) return `${active.length} climate ${active.length === 1 ? 'unit is' : 'units are'} active. Ask about a room or set a target temperature.`
  return active.map(({name,value}) => `${name} · ${value.mode === 'heat' ? 'Heat' : 'Cool'} at ${value.targetC}°C`).join(', ') + '.'
}

export function demoSummary(home, view) {
  if (view === 'network') return dns()
  if (view === 'lights') return lights(home.domain, false)
  if (view === 'climate') return climate(home.domain)
  return power(home)
}

// Names resolve only a single, explicit request. The review keeps the actual
// binding and its revision; execution never resolves a name a second time.
function change(home, room, view, value) {
  const light = view === 'lights'
  const matches = Object.values(home.domain.zones).filter(zone => zone.displayName.toLowerCase() === room)
  const zone = matches.length === 1 && matches[0]
  const entity = zone && entitiesForZone(home.domain, zone.id)[light ? 'light' : 'climate']
  if (!entity) return {view, text:`Choose one room with a ${light ? 'light' : 'climate unit'} in ${light ? 'Lights' : 'Climate'}.`}
  if (entity.reported.quality !== 'ok') return {view, text:'That room needs a fresh reading before I can suggest a change.'}
  const prior = entity.reported.value
  const old = light ? prior.brightnessPct : prior.targetC * 10
  if (old === value && (light || prior.mode === 'heat')) {
    const state = light ? (value ? 'at full brightness' : 'off') : `set to heat at ${value / 10}°C`
    return {view, text:`${zone.displayName} is already ${state}.`}
  }
  const proposal = Object.freeze({
    command_id:'demo-' + crypto.randomUUID(), target:entity.id, zoneId:zone.id, name:zone.displayName,
    kind:light ? 'brightness' : 'target_temperature', unit:light ? 'percent' : 'tenths_c',
    old_value:old, value, old_mode:prior.mode, expected_epoch:home.domain.cursor.epoch,
    expected_revision:String(entity.revision), expires_utc_ms:home.gateway.currentTime() + 30_000
  })
  const text = light ? `${zone.displayName} lights · ${old}% → ${value}%.` :
    `${zone.displayName} · ${prior.mode} at ${prior.targetC}°C → Heat at ${value / 10}°C.`
  return {view, text, proposal}
}

// Only the fixture session uses this small, closed vocabulary. Read questions
// and negations cannot reach either imperative branch.
export function demoAnswer(home, prompt) {
  const question = prompt.toLowerCase().replace(/\s+/gu, ' ').replace(/[?.!]+$/, '')
  const light = question.match(/^(?:turn|switch) (on|off) (?:the )?(.+?) lights?$/)
  if (light) return change(home, light[2], 'lights', light[1] === 'on' ? 100 : 0)
  const heat = question.match(/^set (?:the )?(.+?) to (\d\d(?:\.\d)?)\s*°?c?$/)
  if (heat) {
    const target = Number(heat[2]) * 10
    if (target < 140 || target > 260 || target % 5) return {view:'climate', text:'Choose a target from 14 to 26°C in half-degree steps.'}
    return change(home, heat[1], 'climate', target)
  }
  if (/dns|internet|network|block|querie|wi-?fi/.test(question)) {
    const top = demoNetwork.hosts.reduce((a,b) => a.blocked >= b.blocked ? a : b)
    return {view:'network', text:`${dns()} ${top.name} had the most blocks (${top.blocked}).`}
  }
  if (/solar|power|watt|grid|energ|electric/.test(question)) return {view:'overview', text:power(home)}
  if (/light|lamp/.test(question)) return {view:'lights', text:lights(home.domain, true)}
  if (/climate|heat|warm|cold|temperat|cool|hot/.test(question)) return {view:'climate', text:climate(home.domain, question)}
  if (/task|to.?do/.test(question)) {
    const tasks = home.tasks.filter(task => !task.done)
    const list = tasks.slice(0, 12).map(task => task.text).join(' · ')
    return {view:'overview', text:tasks.length > 12 ? `${list} · and ${tasks.length - 12} more.` : list || 'No open tasks.'}
  }
  return {text:'This demo can answer questions about power, lights, climate, tasks and DNS. Try “Which lights are on?” or “Set living room to 20°C”.'}
}
