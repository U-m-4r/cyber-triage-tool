// Require a calendar date. Never treat a port, row number or duration as an epoch.
function timestamp(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\d/.test(value)) return NaN
  const iso = value.trim().replace(' ', 'T').replace(/(\.\d{3})\d+/, '$1')
  if (iso.includes('T') && !/(Z|[+-]\d\d:?\d\d)$/i.test(iso)) return NaN
  return Date.parse(iso)
}

export function timelineSeries(caseRecord) {
  const events = []
  for (const row of caseRecord.visual.records) {
    const at = [row.TimeCreated, row.Timestamp, row.observed_at, row.CreatedTime]
      .map(timestamp).find(Number.isFinite)
    if (at == null) continue
    const title = [row.Provider, row.EventID != null && 'Event ' + row.EventID, row.source_file]
      .filter(Boolean).join(' · ')
    events.push({ at, title: title || row.artifact_type, source: row.source_file, severity: row.priority || 'INFO' })
  }
  const activity = (caseRecord.activity || []).map(row => ({
    at: timestamp(row.at), title: row.message, severity: row.severity || 'INFO',
  })).filter(row => Number.isFinite(row.at))
  return { events, activity }
}

export function timeBins(events) {
  if (!events.length) return []
  const times = events.map(event => event.at)
  const start = Math.min(...times)
  const end = Math.max(...times)
  const count = Math.min(16, end - start + 1, Math.max(1, new Set(times).size))
  const bins = Array.from({ length: count }, (_, i) => ({
    start: start + Math.ceil(i * (end - start + 1) / count),
    end: start + Math.ceil((i + 1) * (end - start + 1) / count) - 1,
    rows: [],
  }))
  for (const event of events) {
    const index = Math.floor((event.at - start) * count / (end - start + 1))
    bins[index].rows.push(event)
  }
  return bins
}
