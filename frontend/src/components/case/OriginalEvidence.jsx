import { useState } from 'react'
import { request } from '../../services/apiClient.js'

export default function OriginalEvidence({ caseId, source }) {
  const [pending, setPending] = useState(false)
  const [error, setError] = useState(null)
  async function download() {
    setPending(true); setError(null)
    try {
      const blob = await request(`/cases/${encodeURIComponent(caseId)}/evidence/${encodeURIComponent(source.id)}/original`, {responseType:'blob'})
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url; a.download = source.label || 'evidence.bin'; a.click()
      URL.revokeObjectURL(url)
    } catch (e) { setError(e.message) } finally { setPending(false) }
  }
  return <div>{source.archive?.status === 'RETAINED'
    ? <button disabled={pending} onClick={download}>{pending ? 'Verifying original…' : 'Download hash-verified original'}</button>
    : <p>Original bytes were not retained for this historical intake. Reanalysis requires the external file matching the saved SHA-256.</p>}
    {error && <p role="alert">{error}</p>}</div>
}
