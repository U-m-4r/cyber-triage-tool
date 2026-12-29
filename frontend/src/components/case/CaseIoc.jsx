import { useMemo, useState } from 'react'
import { relationshipEdges } from '../../utils/relationships.js'
import Panel from '../dashboard/Panel.jsx'
import SeverityBadge from '../ui/SeverityBadge.jsx'
import './CaseIoc.css'

const PAGE_SIZE = 6

export default function CaseIoc({ caseRecord }) {
  const { records, truncated } = caseRecord.visual
  const matches = caseRecord.iocs || []
  const edges = useMemo(() => relationshipEdges(records, matches, caseRecord.findings), [caseRecord])
  const [type, setType] = useState('')
  const [page, setPage] = useState(0)
  const [selected, select] = useState(null)
  const filtered = edges.filter(edge => !type || edge.type === type)
  const start = page * PAGE_SIZE
  const visible = filtered.slice(start, start + PAGE_SIZE)
  const focus = visible.find(edge => edge.key === selected)
  const groups = new Map()
  for (const edge of visible) {
    const key = JSON.stringify([edge.leftType, edge.left])
    if (!groups.has(key)) groups.set(key, [])
    groups.get(key).push(edge)
  }

  return <div className="case-ioc">
    <Panel title="Evidence relationships" subtitle={
      `${edges.length} links · ${truncated ? 'Top ' : ''}${records.length} of ${caseRecord.counts.artifacts.toLocaleString()} artifacts · ${matches.length} YARA matches`
    }>
      {edges.length ? <>
        <div className="graph-controls">
          <label>Show <select value={type} onChange={e => { setType(e.target.value); setPage(0); select(null) }}>
            <option value="">All relationships</option>
            {[...new Set(edges.map(edge => edge.type))].map(t => <option key={t}>{t}</option>)}
          </select></label>
          <span>Links {start + 1}–{start + visible.length} of {filtered.length}</span>
          {filtered.length > PAGE_SIZE && <>
            <button disabled={!page} onClick={() => setPage(page - 1)}>Previous</button>
            <button disabled={start + PAGE_SIZE >= filtered.length} onClick={() => setPage(page + 1)}>Next</button>
          </>}
        </div>
        <div className="graph-map" aria-label="Recorded source and entity connections">
          {[...groups].map(([key, group]) => <div className="graph-group" key={key}>
            <div className="graph-source">
              <span className="eyebrow">{group[0].leftType}</span>
              <span className="mono">{group[0].left}</span>
            </div>
            <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
              {group.map((edge, i) => {
                const y = (i + 0.5) * 100 / group.length
                return <path key={edge.key} d={`M0 50 C48 50 52 ${y} 100 ${y}`}
                  className={focus === edge ? 'is-selected' : ''} vectorEffect="non-scaling-stroke" />
              })}
            </svg>
            <div className="graph-targets">
              {group.map(edge => <button key={edge.key} aria-pressed={edge === focus}
                onClick={() => select(edge === focus ? null : edge.key)} title={edge.right}>
                <span className="graph-label">
                  <span className="eyebrow">{edge.type} · {edge.ids.size} {edge.ids.size === 1 ? 'reference' : 'references'}</span>
                  <span className="mono">{edge.right}</span>
                </span>
                {edge.type !== 'YARA' && <SeverityBadge severity={edge.severity} size="sm" />}
              </button>)}
            </div>
          </div>)}
        </div>
        {focus && <p className="graph-selection" role="status">
          <strong>{focus.left}</strong> → {focus.right} · {focus.ids.size} {focus.type === 'YARA' ? 'recorded matches' : 'linked records'}
        </p>}
        <p className="graph-note">Select a node for its full label. Lines link fields recorded together. Severity is the highest linked priority. A link alone does not confirm compromise.</p>
        {truncated && <p className="graph-note">Showing the 150 highest-ranked artifacts plus saved YARA matches.</p>}
      </> : <p>No linked fields recorded yet. Upload evidence containing endpoints, files, events or rule matches.</p>}
    </Panel>
    {matches.length > 0 && <Panel title="Recorded YARA matches" subtitle="Pattern matches require investigator review">
      <ul>{matches.map((hit, i) => <li key={i} className="graph-match">
        <strong>{hit.rule}</strong> · {hit.target} · {hit.meta?.description || 'Pattern matched'}
      </li>)}</ul>
    </Panel>}
  </div>
}
