import {mount} from 'svelte'
import App from './App.svelte'
import AuthGate from './AuthGate.svelte'
import {createSpaceGateway} from './lib/domain/spaceGateway.js'
import {HomeSession} from './lib/session/home.svelte.js'

async function boot() {
  const target = document.getElementById('hearth-root')
  const gateway = createSpaceGateway()
  const mode = await gateway.probe()
  if (mode === 'auth') {
    mount(AuthGate, {target})
    return
  }
  if (mode === 'live') {
    try {
      await gateway.snapshot(new AbortController().signal)
    } catch (error) {
      if (error?.status === 401) {
        mount(AuthGate, {target})
      } else {
        mount(AuthGate, {
          target,
          props: {
            title: 'Ventuno relay unavailable',
            message: 'You are signed in, but the Space has not received a replica from the local Ventuno controller yet. Check home-http-connect, then retry.',
            href: '/hearth/',
            label: 'Retry'
          }
        })
      }
      return
    }
    const now = () => new Date()
    const session = new HomeSession({gateway, now: now()})
    mount(App, {target, props: {session, now}})
    return
  }
  mount(App, {target})
}

void boot()
