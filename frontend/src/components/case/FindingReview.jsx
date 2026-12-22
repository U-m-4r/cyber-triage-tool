import { useState, useEffect } from 'react'
import { request } from '../../services/apiClient.js'

export default function FindingReview({ caseId, artifactId, reviewed, onChange }) {
  const [pending, setPending] = useState(false)
  const [error, setError] = useState(null)
  const [saved, setSaved] = useState(null)
  useEffect(() => setSaved(null), [artifactId, reviewed])
  const current = saved ?? reviewed
  async function toggle() {
    setPending(true); setError(null)
    try {
      const result = await request(`/cases/${encodeURIComponent(caseId)}/artifacts/${encodeURIComponent(artifactId)}/review`,
        { method:'PUT', headers:{'Content-Type':'application/json'}, body:JSON.stringify({reviewed:!current}) })
      setSaved(result.finding.reviewed)
      await onChange?.()
    } catch (e) { setError(e.message) } finally { setPending(false) }
  }
  if (!caseId || !artifactId) return null
  return <div><button disabled={pending} onClick={toggle}>{pending ? 'Saving review…' : current ? 'Reopen finding' : 'Mark reviewed'}</button>
    <span> {current ? 'Reviewed' : 'Awaiting review'}</span>
    {error && <p role="alert">Review not confirmed: {error}</p>}</div>
}
