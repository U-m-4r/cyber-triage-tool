const STATUS_LABELS = {
  COMPLETED: 'Completed', PARTIAL: 'Partial', NOT_APPLICABLE: 'Not applicable',
  UNAVAILABLE: 'Unavailable', SKIPPED_LIMIT: 'Skipped: limit reached',
  INVALID_INPUT: 'Invalid input', FAILED: 'Failed',
}

function count(value) {
  return Number.isInteger(value) && value >= 0 ? value : null
}

function scannerView(key, value) {
  const examined = count(value.examined)
  const skipped = count(value.skipped)
  const findings = count(value.findings)
  const measured = ['COMPLETED', 'PARTIAL'].includes(value.status) && examined > 0
  const resultLabel = value.status === 'NOT_APPLICABLE' ? 'Not applicable'
    : findings > 0 ? `${findings} recorded`
      : !measured ? 'Not evaluated / not recorded'
        : findings === 0 ? 'No indicators matched examined items' : 'Finding count not recorded'
  return { key, ...value, examined, skipped, findings, resultLabel,
    scanner: value.scanner || key,
    statusLabel: STATUS_LABELS[value.status] || 'Unknown status',
    skippedLabel: skipped === null ? 'Unknown' : `${value.skipped_count_exact === false ? 'At least ' : ''}${skipped}`,
  }
}

export function screeningView(result) {
  if (!result?.screening || !Object.keys(result.screening).length) return null
  const scanners = Object.entries(result.screening).map(([key, value]) => scannerView(key, value || {}))
  const applicable = scanners.filter(s => s.status !== 'NOT_APPLICABLE')
  const parsing = result.coverage?.parsing
  const complete = result.overall_scan_status === 'COMPLETED' && applicable.length > 0
    && applicable.every(s => s.status === 'COMPLETED' && s.skipped === 0 && s.skipped_count_exact !== false)
    && (!parsing?.status || parsing.status === 'COMPLETED')
    && parsing?.enumeration_complete !== false && parsing?.skipped_count_exact !== false
    && !(count(parsing?.skipped) > 0) && result.coverage?.disk?.enumeration_complete !== false
  const total = count(result.coverage?.findings_total)
  const examined = applicable.some(s => ['COMPLETED', 'PARTIAL'].includes(s.status) && s.examined > 0)
  const scannerMatches = scanners.some(s => s.findings > 0)
  let outcome = total === null ? 'Finding total not recorded.'
    : total > 0 ? `${total} findings recorded.`
      : scannerMatches ? 'Summary records zero findings, but scanner counts report matches. Review scanner details.'
        : examined ? 'No configured indicators matched the examined items.' : 'No findings recorded; no examined items are confirmed.'
  if (!complete) outcome += ' Coverage is incomplete or not applicable; unexamined items have no detection result.'
  return {
    status: result.overall_scan_status,
    complete,
    coverageLabel: complete ? 'Coverage complete' : applicable.length ? 'Coverage incomplete' : 'No applicable checks',
    outcome,
    type: result.evidence_type,
    count: total,
    truncated: Boolean(result.coverage?.findings_truncated),
    warnings: result.warnings || [],
    scanners,
  }
}
