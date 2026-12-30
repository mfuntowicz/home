import {fixtureForecast} from '../src/lib/domain/fixtures.js'
import {mapLiveSnapshot} from '../src/lib/domain/spaceGateway.js'

export function liveGateway(now) {
  const at = now().getTime()
  const lamp = {id:'lamp', name:'Kitchen', available:true}
  const field = {device_id:lamp.id, target:'lamp/main/brightness', kind:'brightness', unit:'percent', access:'read_write'}
  const reading = {device_id:lamp.id, target:field.target, value:37, quality:'confirmed', revision:'1', observed_utc_ms:at}
  const living = {id:'living', name:'Living room', available:true}
  const livingField = {...field, device_id:living.id, target:'living/main/brightness'}
  const livingReading = {...reading, device_id:living.id, target:livingField.target, value:72}
  const seed = mapLiveSnapshot({
    epoch:'home',revision:'1',areas:[],devices:[lamp,living],
    descriptors:[field,livingField],observations:[reading,livingReading]
  },{now})
  const devices = Array.from({length:8},(_,i) => ({
    id:`sensor-${i}`, name:`Room sensor ${i+1}`, available:true,
    signals:[{target:`temp-${i}`,kind:'temperature',unit:'tenths_c',value:200+i,quality:'confirmed',revision:'1',observed_utc_ms:at}]
  }))
  const activity = Array.from({length:60},(_,i) => {
    const {name,signals} = devices[i % devices.length]
    return {id:`event-${i}`,name,at:at-i*60_000,...signals[0]}
  })
  const samples = Array.from({length:289},(_,i) => ({
    at:at-(288-i)*300_000, importWh:45*i, solarWh:20*i, exportWh:0
  }))
  devices.push({...lamp, signals:[{...field, ...reading}]})
  devices.push({...living, signals:[{...livingField, ...livingReading}]})
  const meter = {samples,consumptionW:780,loadW:780,gridW:540,importW:540,solarW:240,exportW:0}
  const rows = Array.from({length:24},(_,i) => {
    const n = 1 + (i*7)%24
    return [at-(23-i)*3_600_000,20*n,15*n,4*n]
  })
  const view = {revision:'1',devices,activity,meter,dns:{status:'ready',rows},janitor:true}
  const proposal = {
    command_id:'4305274d-8a4c-4150-92e9-24881646ed08', target:field.target, name:lamp.name,
    kind:field.kind, unit:field.unit, old_value:reading.value, value:55,
    expected_epoch:'home', expected_revision:reading.revision, expires_utc_ms:at + 30_000
  }
  const delayed = {...proposal, command_id:'66142bd9-7504-40d0-824c-75fac99d48a0', value:45}
  const next = {
    ...proposal, command_id:'c1d9e61d-47a7-45ea-a7c4-e85a80b8f5cb',
    target:livingField.target, name:living.name, old_value:livingReading.value, value:60
  }
  const reviews = [proposal,delayed,next]
  const denial = Promise.withResolvers()
  const questions = [], submissions = [], lookups = []
  const result = Promise.withResolvers()
  let disconnect
  return {
    kind:'live', currentTime:() => at, snapshot:async () => seed, getLiveView:() => view,
    questions, submissions, lookups, proposal, result, delayed, next, denial,
    async askJanitor(request,onDelta,signal) {
      questions.push(request)
      signal.throwIfAborted()
      if (request.view === 'lights') return {proposal:reviews.shift()}
      onDelta('<b>DNS report</b>\n')
      await Promise.resolve()
      signal.throwIfAborted()
      onDelta(rows.map(([time,queries,,blocked]) =>
        `${new Date(time).toISOString()}: ${blocked} blocked out of ${queries} queries.`).join('\n'))
      return {}
    },
    async confirmJanitor(command_id) {
      submissions.push(command_id)
      if (command_id === delayed.command_id) return denial.promise
      return {command_id, status:'submitted'}
    },
    async janitorStatus(command_id) {
      lookups.push(command_id)
      return {command_id, status:await result.promise}
    },
    disconnect:() => disconnect(),
    subscribe(cursor,onDelta,onGap,onView,onWeather) {
      disconnect = () => onGap('offline')
      onWeather({city:'Paris',updatedAt:at,days:fixtureForecast(at)})
      const heartbeat = setInterval(onView,15_000,view)
      return () => clearInterval(heartbeat)
    }
  }
}
