import { useEffect, useState } from 'react'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import CaseEditor from '../components/case/CaseEditor.jsx'
import IntakePanel from '../components/case/IntakePanel.jsx'
import IntakeHistory from '../components/case/IntakeHistory.jsx'
import '../routes/Integration.css'
import CaseHeader from '../components/case/CaseHeader.jsx'
import CaseTabs from '../components/case/CaseTabs.jsx'
import CaseOverview from '../components/case/CaseOverview.jsx'
import CaseReports from '../components/case/CaseReports.jsx'
import CaseAnalysis from '../components/case/CaseAnalysis.jsx'
import CaseArtifacts from '../components/case/CaseArtifacts.jsx'
import CaseEvidence from '../components/case/CaseEvidence.jsx'
import CaseTimeline from '../components/case/CaseTimeline.jsx'
import CaseIoc from '../components/case/CaseIoc.jsx'
import Icon from '../components/ui/Icon.jsx'
import { CASE_TABS } from '../data/navigation.js'
import { fetchCase } from '../services/caseService.js'
import '../styles/page.css'
import './CaseWorkspacePage.css'
import { onCaseChange, subscribeCaseRefresh } from '../utils/caseRefresh.js'

/** Case workspace: Evidence owns intake; other tabs read its persisted results. */
export default function CaseWorkspacePage() {
  const { caseId } = useParams()
  return <CaseWorkspace key={caseId} />
}

function CaseWorkspace() {
  const { caseId } = useParams()
  const [caseRecord, setCaseRecord] = useState(null)
  const [state, setState] = useState('loading') // 'loading' | 'ready' | 'missing' | 'error'
  const [params, setParams] = useSearchParams()
  const requestedTab = params.get('tab') === 'ai-triage' ? 'analysis' : params.get('tab') || 'overview'
  const activeTab = CASE_TABS.some(tab => tab.id === requestedTab && tab.available)
    ? requestedTab
    : 'overview'
  const setActiveTab = tab => setParams({ tab })
  const [revision, setRevision] = useState(0)
  const reload = async () => { setRevision(value => value + 1) }
  const [error, setError] = useState(null)
  const view = ['timeline', 'ioc-graph'].includes(activeTab) ? activeTab : undefined

  useEffect(() => subscribeCaseRefresh(window, document, () => setRevision(value => value + 1)), [])
  useEffect(() => onCaseChange(() => setRevision(value => value + 1), caseId), [caseId])

  useEffect(() => {
    let cancelled = false
    setState(current => current === 'ready' ? 'ready' : 'loading')
    setError(null)

    const controller = new AbortController()
    fetchCase(caseId, { view, signal: controller.signal }).then((record) => {
      if (cancelled) return
      if (record !== null && (
        typeof record !== 'object' || Array.isArray(record) || record.id !== caseId ||
        typeof record.title !== 'string' || typeof record.status !== 'string' ||
        (view && (record.visual?.view !== view || !Array.isArray(record.visual.records)))
      )) {
        throw new Error('The backend returned an invalid case record.')
      }
      setCaseRecord(record)
      setState(record === null ? 'missing' : 'ready')
    }).catch((err) => {
      if (!cancelled) { setError(err.message); setState('error') }
    })

    return () => {
      cancelled = true
      controller.abort()
    }
  }, [caseId, activeTab, revision, view])

  if (state === 'error') {
    return <div className="page" role="alert"><h1>Case unavailable</h1><p>{error}</p><Link to="/dashboard">Back to Dashboard</Link></div>
  }

  if (state === 'loading') {
    return (
      <div className="page case-workspace case-workspace--loading" role="status">
        <span className="case-workspace__loading-text">Loading case {caseId}…</span>
      </div>
    )
  }

  // Unknown case IDs are a normal outcome once URLs get shared around, so this is
  // a dead end with a way out rather than an error screen.
  if (state === 'missing') {
    return (
      <div className="page case-workspace">
        <div className="case-missing">
          <span className="case-missing__icon">
            <Icon name="search" size={20} />
          </span>
          <p className="case-missing__title">
            No case matches <span className="mono">{caseId}</span>
          </p>
          <p className="case-missing__copy">
            Check the case ID or return to the dashboard to select an existing investigation.
          </p>
          <Link className="case-missing__back" to="/dashboard">
            <Icon name="chevronRight" size={13} className="case-missing__back-icon" />
            Back to Dashboard
          </Link>
        </div>
      </div>
    )
  }

  const activeTabMeta = CASE_TABS.find((tab) => tab.id === activeTab)

  return (
    <div className="page case-workspace">
      <CaseHeader caseRecord={caseRecord} />
      <div className="case-workspace__status">
        <span>Evidence ingestion · <strong>{caseRecord.ingestionStatus || 'Not verified'}</strong></span>
        <span>Investigator status · <strong>{caseRecord.status}</strong></span>
        <button type="button" className="panel-link" onClick={reload}>Refresh case results</button>
      </div>
      {caseRecord.pendingIntakes?.map(intake => <p role="alert" key={intake.id}>Intake {intake.id}: {intake.status}. {intake.recovery || 'Processing is incomplete; inspect intake history before retrying.'}</p>)}
      <CaseEditor caseRecord={caseRecord} onChange={reload} />

      {activeTab === 'overview' && <p className="case-workspace__workflow">Check Evidence for scan coverage, Artifacts for parsed records and Analysis &amp; triage for scoring. Ingestion does not close the investigation.</p>}
      <CaseTabs activeTab={activeTab} onSelect={setActiveTab} />

      {caseRecord.visual?.view !== view ? (
        <p role="status">Loading saved case data…</p>
      ) : activeTab === 'overview' ? (
        <CaseOverview caseRecord={caseRecord} />
      ) : activeTab === 'artifacts' ? (
        <CaseArtifacts key={`${caseId}-${revision}`} caseRecord={caseRecord} />
      ) : activeTab === 'evidence' ? (
        <><IntakePanel key={`intake-${caseId}`} caseId={caseId} onComplete={reload} /><CaseEvidence caseRecord={caseRecord} /><IntakeHistory key={`history-${caseId}`} caseId={caseId} revision={revision} /></>
      ) : activeTab === 'timeline' ? (
        <CaseTimeline key={caseRecord.scoredAt} caseRecord={caseRecord} />
      ) : activeTab === 'ioc-graph' ? (
        <CaseIoc key={caseRecord.scoredAt} caseRecord={caseRecord} />
      ) : activeTab === 'reports' ? (
        <CaseReports key={revision} caseRecord={caseRecord} />
      ) : activeTab === 'analysis' ? (
        <CaseAnalysis
          caseRecord={caseRecord}
          onAnalysisComplete={reload}
        />
      ) : (
        // Unreachable while every other tab is disabled, but the workspace should
        // not render a blank panel if one is ever enabled before it is built.
        <div className="case-workspace__unbuilt">
          <p className="case-workspace__unbuilt-title">{activeTabMeta?.label} is not implemented</p>
          <p className="case-workspace__unbuilt-copy">{activeTabMeta?.phase}</p>
        </div>
      )}
    </div>
  )
}
