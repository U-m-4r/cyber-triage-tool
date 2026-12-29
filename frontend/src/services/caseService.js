import * as api from './apiClient.js'
export async function fetchCase(caseId, { view, ...options } = {}) {
  const query = view ? `?view=${encodeURIComponent(view)}` : ''
  try { return await api.get(`/cases/${encodeURIComponent(caseId)}${query}`, options) }
  catch (error) { if (error.status === 404) return null; throw error }
}
export function createCase(data) { return api.postJson('/cases', data) }
export function updateCase(id, data) {
  return api.request(`/cases/${encodeURIComponent(id)}`, {
    method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data),
  })
}
export function addNote(id, text) { return api.postJson(`/cases/${encodeURIComponent(id)}/notes`, { text }) }
