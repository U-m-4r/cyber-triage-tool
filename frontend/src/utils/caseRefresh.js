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
