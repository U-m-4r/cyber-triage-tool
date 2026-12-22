import { get, request } from './apiClient.js'

/**
 * POST /api/report — generate a PDF report for a case.
 *
 * @param {string} caseId
 * @returns {Promise<Blob>} PDF blob for download.
 */
export async function generateReport(caseId) {
  return request('/report', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ caseId }),
    responseType: 'blob',
  })
}

/**
 * GET /api/reports/:caseId — list previously generated reports.
 */
export function listReports(caseId, options) {
  return get(`/reports/${encodeURIComponent(caseId)}`, options)
}

export function downloadArchivedReport(caseId, reportId) {
  return request(`/reports/${encodeURIComponent(caseId)}/${encodeURIComponent(reportId)}`, {responseType:'blob'})
}
