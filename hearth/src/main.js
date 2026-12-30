import {mount, unmount} from 'svelte'
import App from './App.svelte'
import AuthGate from './AuthGate.svelte'
import {createSpaceGateway} from './lib/domain/spaceGateway.js'
import {HomeSession} from './lib/session/home.svelte.js'

async function boot() {
  const target = document.getElementById('hearth-root')
  if (import.meta.env.DEV || location.protocol === 'file:') {
    mount(App, {target})
    return
  }
  const gateway = createSpaceGateway()
  let mode = await gateway.probe()
  if (mode === 'unavailable') {
    const waiting = mount(AuthGate, {target, props: {
      title: 'Connecting to the Space',
      message: 'The Space is not ready. Retrying automatically.',
      href: '/', label: 'Retry now'
    }})
    let delay = 1000
    while (mode === 'unavailable') {
      await new Promise(resolve => setTimeout(resolve, delay))
      delay = Math.min(30000, delay * 2)
      mode = await gateway.probe()
    }
    await unmount(waiting)
  }
  if (mode === 'auth') {
    mount(AuthGate, {target})
    return
  }
  const now = () => new Date()
  const session = new HomeSession({gateway, now: now()})
  mount(App, {target, props: {session, now}})
}

void boot()
