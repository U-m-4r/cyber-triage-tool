import { screeningView } from '../../utils/screening.js'
import './ScreeningSummary.css'

export default function ScreeningSummary({ result }) {
  const view = screeningView(result)
  if (!view) return <p>Screening coverage was not recorded for this historical evidence.</p>
  return <section className="screening-summary" aria-label="Evidence screening coverage">
    <p><strong>{view.coverageLabel}</strong> · {view.type} · saved status: {view.status || 'Unknown'}</p>
    <p>{view.outcome}</p>
    <p>Coverage describes checks performed. No detection does not establish safety. Risk priority is separate from a model score.</p>
    <div className="screening-summary__table-wrap">
      <table className="screening-summary__table">
        <caption>Saved scanner coverage. Counts describe each scanner’s own scope and must not be added together.</caption>
        <thead><tr><th scope="col">Scanner</th><th scope="col">Coverage</th><th scope="col">Examined</th><th scope="col">Skipped</th><th scope="col">Result</th></tr></thead>
        <tbody>{view.scanners.map(s => <tr key={s.key}>
          <th scope="row">{s.scanner}</th><td>{s.statusLabel}</td><td>{s.examined ?? 'Unknown'}</td><td>{s.skippedLabel}</td><td>{s.resultLabel}</td>
        </tr>)}</tbody>
      </table>
    </div>
    <details><summary>Scanners, coverage and limitations</summary>
      {view.scanners.map(s => <div key={s.key}>
        <p><strong>{s.scanner}: {s.statusLabel}</strong> · {s.examined ?? 'Unknown'} examined · {s.skippedLabel} skipped · {s.resultLabel}</p>
        <p>Scope: {s.input_scope}. {s.reason}</p>
        {s.findings_unit && <p>Finding unit: {s.findings_unit}</p>}
        {s.skipped_count_exact === false && <p>The skipped count is a lower bound; enumeration stopped before the remaining population was known.</p>}
        {s.identifier && <p>Ruleset / model: <code>{s.identifier}</code></p>}
        {s.model && <p>Threshold: {s.model.active_threshold ?? s.model.threshold ?? 'See per-file result'}. {s.model.score_interpretation || 'Static model score is not calibrated confidence.'}</p>}
      </div>)}
      {view.warnings.map((warning, i) => <p key={i}>{warning}</p>)}
      {view.truncated && <p>Finding details are capped; the total includes omitted details.</p>}
      {(result.findings || []).map((f, i) => <details key={i}>
        <summary>{f.priority} · {(f.detection_sources || []).join(', ')} · {Object.values(f.artifact || {}).join(' · ')}</summary>
        <p>Triage risk {f.risk_score}: {f.risk_explanation}</p>
        <pre>{JSON.stringify(f, null, 2)}</pre>
      </details>)}
    </details>
  </section>
}
