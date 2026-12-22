import { test, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { readFrontendConfig } from '../src/services/config.js'
import { fetchCase, createCase, updateCase, addNote } from '../src/services/caseService.js'
import { get, postFile, request } from '../src/services/apiClient.js'
import { generateReport, downloadArchivedReport } from '../src/services/triageService.js'
import { authenticate, getSession } from '../src/services/authService.js'
import { artifactQuery } from '../src/utils/artifactQuery.js'
import { isDashboardResponse } from '../src/utils/dashboardResponse.js'

const originalFetch = globalThis.fetch
afterEach(() => {
  globalThis.fetch = originalFetch
  delete globalThis.sessionStorage
})

test('API configuration is validated and demo mode cannot enable fixtures', () => {
  assert.deepEqual(readFrontendConfig(), { apiBase: '/api' })
  assert.deepEqual(readFrontendConfig({ VITE_DEMO_MODE: 'true' }), { apiBase: '/api' })
  assert.throws(() => readFrontendConfig({ VITE_API_BASE_URL: 'javascript:bad' }))
  assert.throws(() => readFrontendConfig({ VITE_API_BASE_URL: '//unexpected-host' }))
})

test('network failure never substitutes a known sample case', async () => {
  globalThis.fetch = async () => { throw new Error('offline') }
  await assert.rejects(fetchCase('CASE-2026-0147'), { code: 'NETWORK_ERROR' })
})

test('only case 404 maps to a missing case', async () => {
  globalThis.fetch = async () => Response.json({ error: 'Not found' }, { status: 404 })
  assert.equal(await fetchCase('missing'), null)
  globalThis.fetch = async () => Response.json({ error: { code: 'UNAUTHORIZED', message: 'Unauthorized' } }, { status: 401 })
  await assert.rejects(fetchCase('CASE-2026-0147'), { status: 401, code: 'UNAUTHORIZED' })
})

test('database failure cannot look like an empty artifact collection', async () => {
  globalThis.fetch = async () => Response.json({ error: { code: 'DB_UNAVAILABLE', message: 'Database unavailable' } }, { status: 503 })
  await assert.rejects(get(artifactQuery({ caseId: 'UNIT' })), { status: 503, code: 'DB_UNAVAILABLE' })
})

test('artifact detection views and pagination are requested from the server', async () => {
  globalThis.fetch = async url => {
    const { pathname, searchParams: params } = new URL(url, 'http://localhost')
    assert.equal(pathname, '/api/artifacts')
    assert.equal(params.get('case_id'), 'UNIT')
    assert.equal(params.get('view'), 'if_anomaly')
    assert.equal(params.get('offset'), '25')
    assert.equal(params.get('limit'), '25')
    return Response.json({ total: 31, artifacts: [{ artifact_id: 'ART-low-risk' }] })
  }
  const result = await get(artifactQuery({ caseId: 'UNIT', view: 'if_anomaly', offset: 25 }))
  assert.equal(result.total, 31)
  assert.equal(result.artifacts[0].artifact_id, 'ART-low-risk')
})

test('archived report download requests original bytes without generating a new report', async () => {
  globalThis.fetch = async (url, options) => {
    assert.equal(url, '/api/reports/CASE-one/REPORT-one')
    assert.equal(options.method, undefined)
    return new Response('%PDF-original', {headers:{'content-type':'application/pdf'}})
  }
  const result = await downloadArchivedReport('CASE-one','REPORT-one')
  assert.equal(await result.text(), '%PDF-original')
})

test('dashboard failures propagate and a subsequent retry can recover', async () => {
  globalThis.fetch = async () => { throw new Error('offline') }
  await assert.rejects(get('/dashboard'), { code: 'NETWORK_ERROR' })
  globalThis.fetch = async () => Response.json({ investigations: [{ id: 'synthetic' }], metrics: [], recentActivity: [] })
  const data = await get('/dashboard')
  assert.equal(isDashboardResponse(data), true)
  assert.deepEqual(data.investigations, [{ id: 'synthetic' }])
  assert.equal(data.triageSummaries?.synthetic ?? null, null)
})

test('the live dashboard GET returns all overview sections in one response', async () => {
  const dashboard = {
    investigations: [{ id: 'UNIT' }], metrics: [{ value: 1 }], recentActivity: [{ id: 'ACTIVITY-1' }],
    triageSummaries: { UNIT: { threatScore: 25 } },
  }
  globalThis.fetch = async (url, options) => {
    assert.equal(url, '/api/dashboard')
    assert.equal(options.method, 'GET')
    return Response.json(dashboard)
  }
  assert.deepEqual(await get('/dashboard'), dashboard)
})

test('the dashboard response guard rejects missing or invalid overview sections', async () => {
  const dashboard = { investigations: [], metrics: [], recentActivity: [] }
  for (const section of Object.keys(dashboard)) {
    for (const value of [undefined, null, {}]) {
      globalThis.fetch = async () => Response.json({ ...dashboard, [section]: value })
      assert.equal(isDashboardResponse(await get('/dashboard')), false)
    }
  }
})

test('API requests carry the session token without putting it in the URL', async () => {
  globalThis.sessionStorage = { getItem: () => JSON.stringify({ apiToken: 'synthetic-token' }) }
  globalThis.fetch = async (url, options) => {
    assert.equal(url, '/api/cases')
    assert.equal(options.headers.get('Authorization'), 'Bearer synthetic-token')
    return Response.json({ cases: [] })
  }
  assert.deepEqual(await request('/cases'), { cases: [] })
})

test('PDF downloads use the same authenticated request path', async () => {
  globalThis.sessionStorage = { getItem: () => JSON.stringify({ apiToken: 'synthetic-token' }) }
  globalThis.fetch = async (url, options) => {
    assert.equal(url, '/api/report')
    assert.equal(options.headers.get('Authorization'), 'Bearer synthetic-token')
    assert.equal(options.method, 'POST')
    return new Response('%PDF-synthetic', { headers: { 'Content-Type': 'application/pdf' } })
  }
  assert.equal(await (await generateReport('synthetic')).text(), '%PDF-synthetic')
})

function storage() {
  const values = new Map()
  globalThis.sessionStorage = { getItem: key => values.get(key) ?? null,
    setItem: (key, value) => values.set(key, value), removeItem: key => values.delete(key) }
}

test('sign in validates token before storing a session', async () => {
  storage()
  globalThis.fetch = async (url, options) => {
    assert.equal(url, '/api/session')
    assert.equal(options.headers.Authorization, 'Bearer test-token')
    return Response.json({ error: { message: 'Invalid token' } }, { status: 401 })
  }
  await assert.rejects(authenticate({ investigatorId: 'Unit', apiToken: 'test-token' }), /Invalid token/)
  assert.equal(getSession(), null)
  globalThis.fetch = async () => Response.json({ authMode: 'shared-token' })
  await authenticate({ investigatorId: 'Unit', apiToken: 'test-token' })
  assert.equal(getSession().authMode, 'shared-token')
})

test('unauthorized request clears the browser session', async () => {
  storage()
  sessionStorage.setItem('cyber-triage:session', JSON.stringify({ apiToken: 'old' }))
  globalThis.fetch = async () => Response.json({ error: 'Unauthorized' }, { status: 401 })
  await assert.rejects(request('/cases'), { status: 401 })
  assert.equal(getSession(), null)
})

test('cancellation remains AbortError instead of a false service outage', async () => {
  globalThis.fetch = async () => { throw new DOMException('Aborted', 'AbortError') }
  await assert.rejects(request('/cases'), { name: 'AbortError' })
})

test('multipart carries evidence and case ID without forcing a content type', async () => {
  globalThis.fetch = async (url, options) => {
    assert.equal(url, '/api/ingest')
    assert.equal(options.body.get('caseId'), 'UNIT')
    assert.equal(options.body.get('file').name, 'unit.csv')
    assert.equal(options.headers.has('Content-Type'), false)
    assert.equal(options.data, undefined)
    return Response.json({ stored: 1 })
  }
  await postFile('/ingest', new File(['FileName\na.txt\n'], 'unit.csv'), { data: { caseId: 'UNIT' } })
})

test('case mutations use persisted API routes and propagate failures', async () => {
  const calls = []
  globalThis.fetch = async (url, options) => {
    calls.push([url, options.method, JSON.parse(options.body)])
    return Response.json({ id: 'UNIT' })
  }
  await createCase({ title: 'Unit' })
  await updateCase('UNIT', { status: 'REVIEW' })
  await addNote('UNIT', 'Note')
  assert.deepEqual(calls, [['/api/cases', 'POST', { title: 'Unit' }],
    ['/api/cases/UNIT', 'PUT', { status: 'REVIEW' }], ['/api/cases/UNIT/notes', 'POST', { text: 'Note' }]])
})

test('dashboard refetches after earlier request completes', async () => {
  let value = 0
  globalThis.fetch = async (url, options) => {
    assert.equal(url, '/api/dashboard')
    assert.equal(options.cache, 'no-store')
    return Response.json({ investigations: [], metrics: [{ value: ++value }], recentActivity: [] })
  }
  assert.equal((await get('/dashboard')).metrics[0].value, 1)
  assert.equal((await get('/dashboard')).metrics[0].value, 2)
})
