import assert from 'node:assert/strict'
import { test } from 'node:test'
import { deploymentBackoff, uploadMissingChunks } from '../../web/src/deployment-transfer.ts'

const httpError = (status, message) => Object.assign(new Error(message), { status })
const rpcBusy = () => httpError(429, 'Inbound Peer RPC slots are full')
const file = new File([new Uint8Array(20)], 'package.zip')
const upload = { status: 'uploading', offset: 0, received: [] }

test('busy status checks wait and reconcile before resending an unconfirmed chunk', async () => {
  const controller = new AbortController()
  const writes = []
  const received = new Set([4])
  let reads = 0, waiting = 0, concurrent = 0, maxAfterBusy = 0
  let progress = 0
  await uploadMissingChunks({
    file, chunkSize: 4, initial: { ...upload, received: [4], received_bytes: 4 }, signal: controller.signal,
    backoff: { async wait() { waiting++ }, progressed() {} },
    async write(offset) {
      writes.push(offset)
      const running = ++concurrent
      await Promise.resolve()
      concurrent--
      if (offset === 0 && reads === 0) {
        received.add(0)
        throw new TypeError('Response lost after the target wrote chunk 0')
      }
      if (offset === 4 && reads === 0) throw rpcBusy()
      assert.equal(reads, 3)
      maxAfterBusy = Math.max(maxAfterBusy, running)
      received.add(offset / 4)
      return { received_bytes: received.size * 4 }
    },
    async readStatus() {
      assert.deepEqual(writes, [0, 4])
      if (++reads === 1) throw rpcBusy()
      if (reads === 2) throw httpError(504, 'Timed out')
      return { ...upload, received: [...received], received_bytes: received.size * 4 }
    },
    onProgress(bytes) { progress = Math.max(progress, bytes) },
  })
  assert.deepEqual(writes, [0, 4, 4, 8, 12])
  assert.equal(waiting, 3)
  assert.equal(maxAfterBusy, 1)
  assert.equal(progress, file.size)
})

test('a permanent progress error stops the transfer without replaying any chunk', async () => {
  const controller = new AbortController()
  const writes = []
  const denied = httpError(403, 'Permission denied')
  await assert.rejects(uploadMissingChunks({
    file, chunkSize: 4, initial: { ...upload, offset: 4 }, signal: controller.signal,
    backoff: { async wait() {}, progressed() {} },
    async write(offset) { writes.push(offset); throw rpcBusy() },
    async readStatus() { throw denied },
    onProgress() {},
  }), error => error === denied)
  assert.deepEqual(writes, [4, 8])
})

test('leaving the page cancels the wait for the next upload attempt', async () => {
  const controller = new AbortController()
  const wait = deploymentBackoff(controller.signal, () => {}).wait()
  controller.abort()
  await assert.rejects(wait, { name: 'AbortError' })
})
