// The fixture day runs from 16:00 to 16:00. Keep the chart, table and demo
// answers on the same totals; the live projection has no per-host counters.
const hosts = [
  ['Living room TV',416,253,15],
  ['Phone',329,180,13],
  ['Work laptop',241,142,8],
  ['Kitchen speaker',107,72,2],
  ['Ventuno Q',100,64,0]
].map(([name,queries,cached,blocked]) => ({name,queries,cached,blocked,forwarded:queries-cached-blocked}))

const total = key => hosts.reduce((sum,host) => sum + host[key],0)
const queries = total('queries')
const series = [61,87,77,68,64,41,23,17,14,9,6,9,8,7,17,26,48,67,84,59,48,85,96]
series.push(queries - series.reduce((sum,n) => sum+n,0))

export const demoNetwork = {
  hosts, series, queries, cached:total('cached'), forwarded:total('forwarded'), blocked:total('blocked')
}
