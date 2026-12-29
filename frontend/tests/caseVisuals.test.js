import test from 'node:test'
import assert from 'node:assert/strict'
import { relationshipEdges } from '../src/utils/relationships.js'
import { timeBins, timelineSeries } from '../src/utils/timeline.js'
import { notifyCaseChange, onCaseChange } from '../src/utils/caseRefresh.js'

test('network CSV without IPs connects the file to recorded ports, including zero', () => {
  const row = { source_file: 'flows.csv', priority: 'LOW', 'Destination Port': 443 }
  const edges = relationshipEdges([row, { ...row, priority: 'HIGH' }, { ...row, 'Destination Port': 0 }])
  assert.deepEqual(edges.map(e => [e.left, e.right, e.ids.size, e.severity]), [
    ['flows.csv', 'Destination port 443', 2, 'HIGH'], ['flows.csv', 'Destination port 0', 1, 'LOW'],
  ])
  assert.equal(relationshipEdges([]).length, 0)
})

test('recorded hosts, Sysmon activity and YARA targets remain distinct', () => {
  const edges = relationshipEdges([
    { Computer: 'PC-A', EventID: 1, Provider: 'Sysmon', Image: 'one.exe', priority: 'CRITICAL' },
    { Computer: 'PC-B', Image: 'two.exe', priority: 'LOW' },
  ], [{ target: '/marker.txt', rule: 'Marker' }])
  assert.equal(edges.length, 4)
  assert.ok(edges.some(e => e.left === '/marker.txt' && e.right === 'Marker'))
  assert.ok(edges.some(e => e.right === 'Sysmon · Event 1' && e.left === 'PC-A'))
  assert.ok(!edges.some(e => e.left === 'PC-B' && e.right === 'one.exe'))
})

test('time chart separates evidence clocks from ingestion and ignores malformed input', () => {
  const at = '2026-01-01T00:00:00Z'
  const series = timelineSeries({ activity: [{ at }], visual: { records: [
    { TimeCreated: '2020-10-05 20:43:58.351000+00:00', source_file: 'test.evtx' },
    { ingested_at: at }, { Timestamp: 'invalid' }, { TimeCreated: '2026-01-01T00:00:00' },
    { CreatedTime: '2026-01-01T05:30:00+05:30' },
  ] } })
  assert.equal(series.events.length, 2)
  assert.equal(series.events[0].at, Date.parse('2020-10-05T20:43:58.351Z'))
  assert.equal(series.events[1].at, series.activity[0].at)
})

test('time bins handle empty, simultaneous and sparse events without losing boundaries', () => {
  assert.deepEqual(timeBins([]), [])
  assert.equal(timeBins([{ at: 12 }, { at: 12 }])[0].rows.length, 2)
  const rows = Array.from({ length: 5000 }, (_, i) => ({ at: i === 0 ? 0 : 1000000 + i }))
  const bins = timeBins(rows)
  assert.equal(bins.length, 16)
  assert.deepEqual(bins.flatMap(b => b.rows), rows)
  assert.ok(bins.every(b => b.rows.every(r => r.at >= b.start && r.at <= b.end)))
  assert.ok(bins.some(b => !b.rows.length))
})

test('cross-tab notifications refresh the matching case and dashboard only', async t => {
  globalThis.window = { BroadcastChannel }
  t.after(() => { delete globalThis.window })
  const notices = []
  const desktop = new Promise(resolve => t.after(onCaseChange(resolve)))
  const chart = new Promise(resolve => t.after(onCaseChange(resolve, 'new')))
  t.after(onCaseChange(() => notices.push('other'), 'other'))
  notifyCaseChange('new')
  await Promise.all([desktop, chart])
  assert.deepEqual(notices, [])
})
