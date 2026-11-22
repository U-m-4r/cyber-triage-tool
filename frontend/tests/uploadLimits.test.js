import test from 'node:test'
import assert from 'node:assert/strict'
import { uploadSizeError } from '../src/utils/uploadLimits.js'

const limits = { max_upload_bytes: 2048, max_parse_bytes: 1024 }
test('native size limit is inclusive and reports actual parser maximum', () => {
  assert.equal(uploadSizeError({name:'log.evtx', size:1024}, 'native', limits), null)
  assert.match(uploadSizeError({name:'log.EVTX', size:1025}, 'native', limits), /Native parser maximum: 1024 bytes/)
  assert.match(uploadSizeError({name:'SYSTEM.hive', size:1025}, 'native', limits), /preserve the original/)
})
test('HTTP limit is distinct and disk images do not inherit host parser cap', () => {
  assert.equal(uploadSizeError({name:'image.dd', size:1025}, 'native', limits), null)
  assert.match(uploadSizeError({name:'image.dd', size:2049}, 'native', limits), /HTTP upload maximum: 2048 bytes/)
})
