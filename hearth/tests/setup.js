import {setDefaultTimeout} from 'bun:test'

// Vite's middleware-mode SSR compiler starts a real plugin pipeline for the
// unchanged dashboard kit test. Keep Bun's per-test default from cutting that
// first compilation off at five seconds.
setDefaultTimeout(15_000)
