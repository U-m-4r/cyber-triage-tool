/**
 * Minimal fetch wrapper for the Cyber Triage backend.
 *
 * Base URL resolution:
 *   - `VITE_API_BASE_URL` if set (e.g. a deployed backend origin)
 *   - otherwise `/api`, which the Vite dev server proxies to Flask on :5001
 *     (see vite.config.js)
 *
 * Services share error handling and optional session-token authentication.
 */

import { frontendConfig } from './config.js'
import { getSession, signOut } from './authService.js'

const BASE_URL = frontendConfig.apiBase

export class ApiError extends Error {
  constructor(message, { status, code, payload } = {}) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.payload = payload
  }
}

/**
 * @param {string} path  Endpoint path relative to the API base, e.g. `/health`.
 * @param {RequestInit & { responseType?: 'blob' }} [options] Successful responses default to JSON objects.
 */
export async function request(path, options = {}) {
  let response
  const { responseType, ...fetchOptions } = options
  const headers = new Headers(fetchOptions.headers)
  const token = getSession()?.apiToken
  if (token && !headers.has('Authorization')) headers.set('Authorization', `Bearer ${token}`)
  try {
    response = await fetch(`${BASE_URL}${path}`, { cache: 'no-store', ...fetchOptions, headers })
  } catch (cause) {
    if (cause.name === 'AbortError') throw cause
    throw new ApiError('Unable to reach the Cyber Triage backend.', {
      code: 'NETWORK_ERROR',
      payload: cause,
    })
  }

  if (response.ok && responseType === 'blob') return response.blob()
  if (response.status === 401) signOut()

  const contentType = (response.headers.get('content-type') ?? '').split(';')[0].trim().toLowerCase()
  const isJson = contentType === 'application/json' ||
    (contentType.startsWith('application/') && contentType.endsWith('+json'))
  const invalidResponse = { status: response.status, code: 'INVALID_RESPONSE' }
  if (response.ok && !isJson) {
    const received = contentType || 'a response without a Content-Type header'
    throw new ApiError(`Expected a JSON object from the backend but received ${received}.`, invalidResponse)
  }

  let body
  try {
    body = isJson ? await response.json() : await response.text()
  } catch (cause) {
    if (cause.name === 'AbortError') throw cause
    throw new ApiError('The backend returned malformed JSON.', invalidResponse)
  }

  if (!response.ok) {
    // backend/app.py returns either {error: {code, message}} or {error: "..."}.
    const error = typeof body === 'object' && body !== null ? body.error : null
    const message =
      (typeof error === 'object' && error?.message) ||
      (typeof error === 'string' && error) ||
      `Request failed with status ${response.status}`

    throw new ApiError(message, {
      status: response.status,
      code: (typeof error === 'object' && error?.code) || 'HTTP_ERROR',
      payload: body,
    })
  }

  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    throw new ApiError('Expected a JSON object from the backend.', invalidResponse)
  }
  return body
}

export function get(path, options) {
  return request(path, { method: 'GET', ...options })
}

export function postJson(path, data, options) {
  return request(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
    ...options,
  })
}

/** Multipart upload. The backend reads the part named `file`. */
export function postFile(path, file, options = {}) {
  const { data, ...requestOptions } = options
  const form = new FormData()
  form.append('file', file)
  if (data) {
    for (const [key, value] of Object.entries(data)) {
      form.append(key, value)
    }
  }
  return request(path, { method: 'POST', body: form, ...requestOptions })
}

export { BASE_URL }
