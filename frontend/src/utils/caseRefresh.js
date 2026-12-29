// Other tabs fetch their own authorized data. Only the case ID crosses tabs.
export function notifyCaseChange(caseId) {
  if (!window.BroadcastChannel) return
  const channel = new window.BroadcastChannel('triage-case-changes')
  channel.postMessage(caseId)
  channel.close()
}

export function onCaseChange(refresh, caseId) {
  if (!window.BroadcastChannel) return
  const channel = new window.BroadcastChannel('triage-case-changes')
  channel.onmessage = ({ data }) => {
    if (!caseId || data === caseId) refresh()
  }
  return () => channel.close()
}

// Refetch saved results on returning to the workspace. Never initiates analysis.
export function subscribeCaseRefresh(windowTarget, documentTarget, refresh) {
  const visible = () => { if (documentTarget.visibilityState === 'visible') refresh() }
  windowTarget.addEventListener('focus', refresh)
  documentTarget.addEventListener('visibilitychange', visible)
  return () => {
    windowTarget.removeEventListener('focus', refresh)
    documentTarget.removeEventListener('visibilitychange', visible)
  }
}
