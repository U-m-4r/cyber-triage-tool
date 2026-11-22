import test from 'node:test'
import assert from 'node:assert/strict'
import { subscribeCaseRefresh } from '../src/utils/caseRefresh.js'

test('returning to a case requests saved data; hidden windows and unmounted cases do not refresh', () => {
  const win = new EventTarget(), doc = new EventTarget()
  let calls = 0
  doc.visibilityState = 'hidden'
  const stop = subscribeCaseRefresh(win, doc, () => calls++)
  doc.dispatchEvent(new Event('visibilitychange'))
  assert.equal(calls, 0)
  doc.visibilityState = 'visible'
  doc.dispatchEvent(new Event('visibilitychange'))
  win.dispatchEvent(new Event('focus'))
  assert.equal(calls, 2)
  stop()
  win.dispatchEvent(new Event('focus'))
  doc.dispatchEvent(new Event('visibilitychange'))
  assert.equal(calls, 2)
})
