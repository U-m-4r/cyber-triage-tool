export function artifactQuery({ caseId, type = '', severity = '', view = 'all', query = '', offset = 0 } = {}) {
  return `/artifacts?${new URLSearchParams({
    type, severity, view, q: query, offset, limit: 25,
    ...(caseId ? { case_id: caseId } : {}),
  })}`
}
