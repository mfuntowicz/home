import {fixtureForecast} from '../src/lib/domain/fixtures.js'
import {mapLiveSnapshot} from '../src/lib/domain/spaceGateway.js'

export function liveGateway(now) {
  const at = now().getTime()
  const seed = mapLiveSnapshot({epoch:'home',revision:'1',areas:[],devices:[],descriptors:[],observations:[]},{now})
  const devices = Array.from({length:8},(_,i) => ({
    id:`sensor-${i}`, name:`Room sensor ${i+1}`, available:true,
    signals:[{target:`temp-${i}`,kind:'temperature',unit:'tenths_c',value:200+i,quality:'confirmed',observed_utc_ms:at}]
  }))
  const activity = Array.from({length:60},(_,i) => {
    const {name,signals} = devices[i % devices.length]
    return {id:`event-${i}`,name,at:at-i*60_000,...signals[0]}
  })
  const samples = Array.from({length:289},(_,i) => ({
    at:at-(288-i)*300_000, importWh:45*i, solarWh:20*i, exportWh:0
  }))
  const meter = {samples,consumptionW:780,loadW:780,gridW:540,importW:540,solarW:240,exportW:0}
  const rows = Array.from({length:24},(_,i) => {
    const n = 1 + (i*7)%24
    return [at-(23-i)*3_600_000,20*n,15*n,4*n]
  })
  const view = {revision:'1',devices,activity,meter,dns:{status:'ready',rows}}
  return {
    kind:'live', currentTime:now, snapshot:async () => seed, getLiveView:() => view,
    subscribe(cursor,onDelta,onGap,onView,onWeather) {
      onWeather({city:'Paris',updatedAt:at,days:fixtureForecast(at)})
      const heartbeat = setInterval(onView,15_000,view)
      return () => clearInterval(heartbeat)
    }
  }
}
