import test from 'node:test'
import assert from 'node:assert/strict'
import { screeningView } from '../src/utils/screening.js'

test('historical evidence has unknown screening rather than a clean verdict', () => {
  assert.equal(screeningView(undefined), null)
  assert.equal(screeningView({}), null)
})

test('coverage adapter preserves unavailable, skipped and measured zero counts', () => {
  const view = screeningView({ overall_scan_status:'PARTIAL', evidence_type:'file_export',
    coverage:{findings_total:0}, warnings:['unavailable'],
    screening:{yara:{status:'UNAVAILABLE', examined:0, skipped:1}, pe_ml:{status:'NOT_APPLICABLE'}} })
  assert.equal(view.count, 0)
  assert.equal(view.status, 'PARTIAL')
  assert.equal(view.scanners[0].status, 'UNAVAILABLE')
  assert.equal(view.scanners[1].status, 'NOT_APPLICABLE')
  assert.deepEqual(view.warnings, ['unavailable'])
})

function savedResult(scanner, coverage = {}, overall = 'COMPLETED') {
  return { overall_scan_status: overall, evidence_type: 'file_export',
    coverage: { findings_total: 0, ...coverage },
    screening: { yara: { scanner: 'YARA', status: 'COMPLETED', examined: 5, skipped: 0, findings: 0, ...scanner } } }
}

test('completed zero-match examination is distinct from incomplete coverage', () => {
  const view = screeningView(savedResult())
  assert.equal(view.complete, true)
  assert.equal(view.coverageLabel, 'Coverage complete')
  assert.equal(view.outcome, 'No configured indicators matched the examined items.')
  assert.equal(view.scanners[0].resultLabel, 'No indicators matched examined items')
})

for (const status of ['UNAVAILABLE', 'FAILED', 'SKIPPED_LIMIT', 'INVALID_INPUT', 'UNRECOGNIZED']) {
  test(`${status} with zero findings is not a completed negative detection`, () => {
    const view = screeningView(savedResult({ status, examined: 0, skipped: 1 }))
    assert.equal(view.complete, false)
    assert.equal(view.coverageLabel, 'Coverage incomplete')
    assert.equal(view.scanners[0].resultLabel, 'Not evaluated / not recorded')
    assert.match(view.outcome, /no examined items are confirmed/)
    assert.match(view.outcome, /unexamined items have no detection result/)
    assert.doesNotMatch(view.outcome, /No configured indicators matched/)
  })
}

test('partial zero matches are limited to examined items; skipped counts can be lower bounds', () => {
  const view = screeningView(savedResult({ status: 'PARTIAL', skipped: 2, skipped_count_exact: false }, {}, 'PARTIAL'))
  assert.equal(view.complete, false)
  assert.match(view.outcome, /examined items/)
  assert.match(view.outcome, /Coverage is incomplete/)
  assert.equal(view.scanners[0].skippedLabel, 'At least 2')
})

test('positive detections remain visible when coverage is incomplete', () => {
  const view = screeningView(savedResult({ status: 'PARTIAL', findings: 2, skipped: 3 }, { findings_total: 2 }, 'PARTIAL'))
  assert.equal(view.count, 2)
  assert.equal(view.scanners[0].resultLabel, '2 recorded')
  assert.match(view.outcome, /^2 findings recorded/)
  assert.equal(view.complete, false)
})

test('non-applicable scanners do not reduce completed applicable coverage', () => {
  const result = savedResult()
  result.screening.pe_ml = { status: 'NOT_APPLICABLE' }
  const view = screeningView(result)
  assert.equal(view.complete, true)
  assert.equal(view.scanners[1].resultLabel, 'Not applicable')
  const none = screeningView({ screening: { pe_ml: { status: 'NOT_APPLICABLE' } } })
  assert.equal(none.complete, false)
  assert.equal(none.coverageLabel, 'No applicable checks')
})

test('unknown counts and historical empty coverage never become measured zeros', () => {
  assert.equal(screeningView({ screening: {} }), null)
  const view = screeningView(savedResult({ examined: undefined, skipped: undefined, findings: undefined }, { findings_total: undefined }))
  assert.equal(view.count, null)
  assert.equal(view.scanners[0].examined, null)
  assert.equal(view.scanners[0].skippedLabel, 'Unknown')
  assert.equal(view.complete, false)
  assert.match(view.outcome, /Finding total not recorded/)
})

test('incomplete enumeration, parsing or skipped items prevent a complete headline', () => {
  for (const coverage of [
    { parsing: { status: 'PARTIAL' } },
    { parsing: { status: 'COMPLETED', skipped: 1 } },
    { parsing: { enumeration_complete: false } },
    { disk: { enumeration_complete: false } },
  ]) assert.equal(screeningView(savedResult({}, coverage)).complete, false)
  assert.equal(screeningView(savedResult({ skipped: 1 })).complete, false)
})

test('zero examined items cannot be described as a no-match examination', () => {
  const view = screeningView(savedResult({ examined: 0 }))
  assert.match(view.outcome, /no examined items are confirmed/)
  assert.equal(view.scanners[0].resultLabel, 'Not evaluated / not recorded')
})

test('inconsistent saved finding totals do not hide scanner matches', () => {
  const view = screeningView(savedResult({ findings: 2 }))
  assert.match(view.outcome, /scanner counts report matches/)
  assert.doesNotMatch(view.outcome, /No configured indicators matched/)
})
