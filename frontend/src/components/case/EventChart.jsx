import { useMemo, useState } from 'react'
import { timeBins, timelineSeries } from '../../utils/timeline.js'
import Panel from '../dashboard/Panel.jsx'
import './EventChart.css'

const label = ms => new Date(ms).toISOString().replace('T', ' ').replace(/(\.000)?Z$/, '')

export default function EventChart({ caseRecord }) {
  const series = useMemo(() => timelineSeries(caseRecord), [caseRecord])
  const [mode, setMode] = useState(null)
  const [file, setFile] = useState('')
  const [selected, setSelected] = useState(null)
  const source = mode || (series.events.length ? 'events' : 'activity')
  const files = [...new Set(series.events.map(row => row.source).filter(Boolean))]
  const rows = useMemo(() => source === 'events' && file
    ? series.events.filter(row => row.source === file) : series[source], [series, source, file])
  const bins = useMemo(() => timeBins(rows), [rows])
  const peak = Math.max(0, ...bins.map(bin => bin.rows.length))
  const active = bins[selected]
  const detail = new Map()
  for (const row of active?.rows || []) detail.set(row.title, (detail.get(row.title) || 0) + 1)
  const { records, truncated } = caseRecord.visual
  return <Panel title="Events over time"
    subtitle={`${rows.length.toLocaleString()} ${source === 'events' ? 'dated artifacts' : 'case actions'} · UTC · Select a bar for details`}>
    <div className="event-chart__tabs">
      {['events', 'activity'].map(key => <button key={key} aria-pressed={source === key}
        disabled={!series[key].length} onClick={() => { setMode(key); setSelected(null) }}>
        {key === 'events' ? 'Recorded events' : 'Case activity'} ({series[key].length.toLocaleString()})
      </button>)}
      {source === 'events' && files.length > 1 && <select aria-label="Timeline evidence file"
        value={file} onChange={e => { setFile(e.target.value); setSelected(null) }}>
        <option value="">All evidence files</option>
        {files.map(name => <option key={name}>{name}</option>)}
      </select>}
    </div>
    {bins.length > 0 && <>
      <div className="event-chart" role="group" aria-label="Event counts over equal time intervals">
        <div className="event-chart__scale"><span>{peak.toLocaleString()}</span><span>0</span></div>
        <div className="event-chart__plot">
          {bins.map((bin, index) => {
            const count = bin.rows.length
            const description = `${label(bin.start)} – ${label(bin.end)} UTC · ${count} records`
            return <button key={index} aria-label={description} title={description} disabled={!count}
              aria-pressed={selected === index} onClick={() => setSelected(index === selected ? null : index)}>
              {count > 0 && <span style={{ height: (count / peak * 100) + '%' }}>
                <b>{count.toLocaleString()}</b>
              </span>}
            </button>
          })}
        </div>
      </div>
      <div className="event-chart__axis">
        <span>{label(bins[0].start)}</span>
        {bins.length > 1 && <span>{label(bins.at(-1).end)}</span>}
      </div>
    </>}
    {active && <div className="event-chart__detail" role="status">
      <strong>{label(active.start)}{active.end !== active.start && ' – ' + label(active.end)} UTC · {active.rows.length} {active.rows.length === 1 ? 'record' : 'records'}</strong>
      {[...detail].map(([title, count]) => <div key={title}>{count} × {title}</div>)}
    </div>}
    <p className="event-chart__note">
      {!series.events.length && 'No usable event timestamps in this selection. '}
      {source === 'activity' ? 'Case activity shows workspace actions, including uploads. These times do not establish when an incident occurred.'
        : file ? `Showing ${rows.length.toLocaleString()} dated records from ${file}. Upload times are excluded.`
          : `${series.events.length.toLocaleString()} of ${records.length.toLocaleString()} selected records have event or file creation times. Upload times are excluded.`}
      {truncated && ` Chart sample limited to the top ${records.length.toLocaleString()} of ${caseRecord.counts.artifacts.toLocaleString()} artifacts by risk.`}
    </p>
  </Panel>
}
