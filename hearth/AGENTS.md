# Hearth · Maison

Read Hearth-Svelte5-Plan.md before editing. The kit is a working private prototype. Preserve the reference HTML for comparisons. The demo has no network dependency at runtime and no authority over real devices.

1. State the target behavior and write a failing test first. Reproduce the failure before implementation.
2. Keep the Svelte source canonical. Never hand-edit the bundle. Keep UI events, domain state and renderer separate. Use typed, explicit, idempotent physical commands with driver confirmation for live work.
3. Run `node --test` and `npm run build` after installing the declared packages. Run `python tools/test_calibrate.py` for model work. Regenerate the offline copy with `node tools/offline.mjs` after a successful build.
4. For UI edits run the browser scenarios in section 9 of the plan. Report exact checks and any gaps. Verify keyboard, touch, theme, reduced motion and responsive layouts.
5. Protect source drawings, device bindings, calendar data and credentials. Use the synthetic room for public tests. Do not publish private geometry, screenshots or bundles. Keep sample readings clearly labeled and isolate simulation from hardware.
6. Make one scoped change at a time. Include failure handling, rollback and measured evidence for performance claims.
