import assert from 'node:assert/strict'
import {Script} from 'node:vm'
import {compileModel, diagnosticOverlay, serializeModel} from './model.js'

// Keep the diagnostic assets separate from the dashboard. Only the public
// synthetic trace is part of this build; never package arbitrary local traces.
const model = compileModel(await Bun.file('tools/example.json').json())
assert.ok(await Bun.file('dist/model.json').text() === serializeModel(model), 'Rebuild the synthetic model first')
assert.ok(await Bun.file('dist/model.svg').text() === diagnosticOverlay(model), 'Rebuild the diagnostic overlay first')
const app = await Bun.file('dist/app.js').text()
const shell = await Bun.file('index.html').text()
assert.ok(app.includes('.timeRow') && app.includes('hearth-root') && app.includes('Forecast'))
assert.doesNotMatch(app,/<\/script/i)
new Script(app)
const page = shell.replace('<script type="module" src="/src/main.js"></script>',()=>'<script>'+app+'</script>')
assert.ok(page.includes(app))
assert.doesNotMatch(page,/<script[^>]+src=|<link[^>]+href=/i)
const bytes = await Bun.write('dist/Hearth.html', page)
console.log(`Wrote dist/Hearth.html, ${bytes} bytes`)
