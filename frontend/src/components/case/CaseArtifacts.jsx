import { useState } from 'react'
import SeverityBadge from '../ui/SeverityBadge.jsx'
import useApi from '../../hooks/useApi.js'
import FindingReview from './FindingReview.jsx'
import './CaseArtifacts.css'

const TYPE_OPTIONS = [
  { id: '', label: 'All types' },
  { id: 'network', label: 'Network' },
  { id: 'system_log', label: 'System log' },
  { id: 'file', label: 'File' },
  { id: 'registry', label: 'Registry' },
]

const SEVERITY_OPTIONS = [
  { id: '', label: 'All severities' },
  { id: 'CRITICAL', label: 'Critical' },
  { id: 'HIGH', label: 'High' },
  { id: 'MEDIUM', label: 'Medium' },
  { id: 'LOW', label: 'Low' },
]

// Per-type "detail" so one table can render heterogeneous artifacts honestly:
// each type surfaces the field an investigator scans first.
function artifactDetail(a) {
  switch (a.artifact_type) {
    case 'registry':
      return a.RegistryKey || '—'
    case 'file':
      return a.FilePath || a.FileName || '—'
    case 'system_log':
      return `EventID ${a.EventID ?? '—'} · ${a.Provider || 'Provider not recorded'} · ${a.TimeCreated || 'Time not recorded'} · ${a.EventSummary || 'Historical event; summary not recorded'}`
    case 'network':
      return `${a['Flow Packets/s'] ?? '—'} pkt/s · ${a['Flow Bytes/s'] ?? '—'} B/s`
    default:
      return '—'
  }
}

/**
 * Artifacts tab — filterable explorer over scored, ingested artifacts
 * (Requirement #2). Also hosts the ingest control so an investigator can pull a
 * log / registry / pcap / file listing into the case from here.
 */
export default function CaseArtifacts({ caseRecord, onChange }) {
  const [type, setType] = useState('')
  const [severity, setSeverity] = useState('')
  const [query, setQuery] = useState('')
  const [view, setView] = useState('all')
  const [offset, setOffset] = useState(0)
  const [revision, refresh] = useState(0)
  const params = new URLSearchParams({ type, severity, view, q: query, offset, limit: 25,
    ...(caseRecord?.id ? { case_id: caseRecord.id } : {}) })
  const { data, loading, error } = useApi(`/artifacts?${params}`, revision)
  function filter(setter, value) { setter(value); setOffset(0) }
  return <div className="case-artifacts">
    <p><strong>LIVE APPLICATION ANALYSIS</strong> · Flagged artifacts are review findings. Accuracy and recall require separate ground truth.</p>
    <p>Network intrusion predictions and anomaly decisions use the selected detector. PE malware predictions use static file features.
      YARA findings, ML model scores, and final triage risk are separate signals; none establishes proof of compromise.</p>
    {caseRecord && <p>Upload files in the Evidence tab. This explorer shows the resulting stored artifacts.</p>}
    <div className="integration-controls"><input aria-label="Search artifacts" placeholder="Search source, path, rules" value={query} onChange={e => filter(setQuery, e.target.value)} />
      <select className="artifacts-select" aria-label="Detection view" value={view} onChange={e => filter(setView, e.target.value)}>
        <option value="all">All artifacts · combined risk</option>
        <option value="if_anomaly">Isolation Forest · anomaly ranking</option>
        <option value="network_flags">Network model flags</option>
        <option value="rule_matches">Rule matches</option>
      </select>
      <button onClick={() => refresh(v => v + 1)}>Refresh artifacts</button></div>
    {view === 'if_anomaly' && <p>Network flows ordered by saved IF decision score, lowest first. Negative scores indicate anomalies at the original threshold.
      This includes normal decisions and excludes artifacts without a recorded IF score. Compare scores within the same model version; model IDs appear below.</p>}
    {view === 'network_flags' && <p>Saved network anomaly or attack decisions, including those with low combined risk. Historical artifacts without a recorded model decision are excluded.</p>}
    {view === 'rule_matches' && <p>Artifacts with recorded YARA or forensic rule matches. Model-only flags are available in the network model view.</p>}
    {error && <p role="alert">Artifacts unavailable: {error}</p>}
    {!error && <ArtifactTable rows={data?.artifacts || []} total={data?.total || 0} loading={loading}
      type={type} setType={v => filter(setType, v)} severity={severity} setSeverity={v => filter(setSeverity, v)} onReview={() => refresh(v => v + 1)} />}
    <div className="integration-controls"><button disabled={!offset || loading} onClick={() => setOffset(v => Math.max(0, v - 25))}>Previous</button>
      <span>Page {Math.floor(offset / 25) + 1}</span><button disabled={loading || !data || offset + 25 >= data.total} onClick={() => setOffset(v => v + 25)}>Next</button></div>
  </div>
}

export function ArtifactTable({ rows, total, loading, type, setType, severity, setSeverity, onReview }) {
  return (
    <section className="artifacts-explorer">
      <div className="artifacts-toolbar">
        <select
          className="artifacts-select"
          value={type}
          onChange={(e) => setType(e.target.value)}
          aria-label="Filter by type"
        >
          {TYPE_OPTIONS.map((o) => (
            <option key={o.id} value={o.id}>{o.label}</option>
          ))}
        </select>
        <select
          className="artifacts-select"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          aria-label="Filter by severity"
        >
          {SEVERITY_OPTIONS.map((o) => (
            <option key={o.id} value={o.id}>{o.label}</option>
          ))}
        </select>
        <span className="artifacts-count">
          {loading ? 'Loading…' : `${rows.length} shown of ${total}`}
        </span>
      </div>

      {!loading && rows.length === 0 ? (
        <p className="artifacts-empty">
          No artifacts match. Ingest evidence above, or clear the filters.
        </p>
      ) : (
        <div className="artifacts-table-wrap">
          <table className="artifacts-table">
            <thead>
              <tr>
                <th>Triage priority</th>
                <th>Risk</th>
                <th>ML prediction / score</th>
                <th>Type</th>
                <th>Detail</th>
                <th>YARA / forensic rules</th>
                <th>Source</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((a) => (
                <tr key={a.artifact_id}>
                  <td><SeverityBadge severity={a.priority} size="sm" /><FindingReview caseId={a.case_id} artifactId={a.artifact_id} reviewed={a.reviewed} onChange={onReview} /></td>
                  <td className="artifacts-risk">{a.risk_score}</td>
                  <td className="artifacts-model"><span>{a.pe_ml ? `PE ML: ${a.pe_ml.status}` : a.prediction || 'Rules only'}</span>
                    {a.pe_ml?.status === 'CLASSIFIED' && <div>{a.pe_ml.prediction} · model score {a.pe_ml.model_score?.toFixed(6)} · threshold {a.pe_ml.threshold}<p>Not calibrated confidence</p><p>{a.pe_ml.model_id}</p><p>{a.pe_ml.file_type}</p></div>}
                    {a.pe_ml?.reason && <p>{a.pe_ml.reason}</p>}
                    {a.pe_ml && <p>{a.risk_explanation}</p>}
                    {a.decision_score != null && <p>Score {Number(a.model_score ?? a.decision_score).toFixed(6)} · threshold {a.decision_threshold ?? 'Not recorded'}</p>}
                    {a.model_id && <div className="mono">{a.model_id}</div>}</td>
                  <td className="artifacts-type">{a.artifact_type}</td>
                  <td className="artifacts-detail mono">{artifactDetail(a)}
                    <details><summary>Identity, priority reason and screening</summary>
                      <p>Evidence SHA-256: {a.evidence_sha256 || 'Not recorded'}</p>
                      <p>Artifact: {a.artifact_id} · record: {a.RecordID || (a.record_id ?? 'Not recorded')} · source row: {a.source_row ?? 'Not recorded'}</p>
                      <p>{a.risk_explanation || 'Priority explanation was not recorded for this historical artifact.'}</p>
                      {a.network_rule_policy && <><p>Network heuristic policy: {a.network_rule_policy.id}</p>
                        {Object.entries(a.network_rule_policy.thresholds).map(([field, value]) => <p key={field}>{field}: {value}</p>)}
                        <p>{a.network_rule_policy.interpretation}</p></>}
                      {Object.keys(a.scanner_coverage || {}).length ? Object.entries(a.scanner_coverage).map(([scanner, status]) => <p key={scanner}>{scanner}: {status}</p>) : <p>Screening coverage was not recorded.</p>}
                    </details>
                    {a.scan_status && <details><summary>{a.scan_status}</summary>
                      <p>{a.scan_reason}</p><p>SHA-256: {a.sha256 || 'Unavailable'}</p>
                      <p>Volume offset: {a.volume_offset}; inode: {a.inode}</p>
                      {(a.yara_matches || []).map((hit, i) => <p key={i}>{hit.rule}: {hit.meta?.description} (indicator requiring investigation)</p>)}
                    </details>}
                  </td>
                  <td className="artifacts-rules">{a.matched_rules}</td>
                  <td className="artifacts-source mono">{a.source_file}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}

