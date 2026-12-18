import { uiText } from './i18n'
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex } from '@noble/hashes/utils.js'

export const digestBytes = (data: Uint8Array) => bytesToHex(sha256(data))
export async function digestFile(file: File, progress: (size: number) => void, alive: () => boolean) {
  const hash = sha256.create()
  const step = 1024 * 1024
  for (let offset = 0; offset < file.size; offset += step) {
    if (!alive()) throw new Error(uiText("文件读取已暂停，可重新选择文件后继续。"))
    hash.update(new Uint8Array(await file.slice(offset, offset + step).arrayBuffer()))
    progress(Math.min(offset + step, file.size))
    // Keep input and paint responsive even for multi-hundred-megabyte archives.
    await new Promise(resolve => setTimeout(resolve, 0))
  }
  return bytesToHex(hash.digest())
}

export function temporaryDeploymentFailure(error: unknown) {
  if (error instanceof Error && 'status' in error && typeof error.status === 'number') {
    return [408, 429, 500, 502, 503, 504].includes(error.status)
  }
  return error instanceof TypeError || error instanceof DOMException && error.name === 'TimeoutError'
}

export function deploymentBackoff(signal: AbortSignal, onWaiting: (waiting: boolean) => void) {
  let attempts = 0, deadline = 0
  return {
    async wait() {
      signal.throwIfAborted()
      const now = performance.now()
      deadline ||= now + 120_000
      if (now >= deadline) throw new Error(uiText("目标节点长时间未响应，已保存上传进度，可继续部署。"))
      onWaiting(true)
      const delay = Math.min(deadline - now, Math.min(5000, 600 * 2 ** attempts++) + Math.random() * 250)
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => { signal.removeEventListener('abort', abort); resolve() }, delay)
        function abort() { clearTimeout(timer); reject(signal.reason) }
        signal.addEventListener('abort', abort, { once: true })
      })
    },
    progressed() {
      attempts = 0
      deadline = 0
      onWaiting(false)
    },
  }
}

type Backoff = ReturnType<typeof deploymentBackoff>

export async function retryDeploymentRequest<T>(request: () => Promise<T>, backoff: Backoff): Promise<T> {
  for (;;) {
    try { return await request() }
    catch (error) {
      if (!temporaryDeploymentFailure(error)) throw error
      await backoff.wait()
    }
  }
}

type UploadStatus = { status: string; offset: number; received?: number[]; received_bytes?: number }

export async function uploadMissingChunks({ file, chunkSize, initial, signal, backoff, readStatus, write, onProgress }: {
  file: File; chunkSize: number; initial: UploadStatus; signal: AbortSignal; backoff: Backoff;
  readStatus: () => Promise<UploadStatus>;
  write: (offset: number, data: Uint8Array<ArrayBuffer>) => Promise<{ received_bytes: number }>;
  onProgress: (total: number) => void;
}) {
  const total = Math.ceil(file.size / chunkSize)
  const pending = new Set(Array.from({ length: total }, (_, index) => index))
  function reconcile(status: UploadStatus) {
    for (const index of status.received ?? []) pending.delete(index)
    for (let index = 0; index < Math.floor(status.offset / chunkSize); index++) pending.delete(index)
    onProgress(status.received_bytes ?? status.offset)
  }
  reconcile(initial)
  let width = 2
  while (pending.size) {
    signal.throwIfAborted()
    const batch = []
    for (const index of pending) {
      batch.push(index)
      if (batch.length === width) break
    }
    const results = await Promise.allSettled(batch.map(async index => {
      const offset = index * chunkSize
      const data = new Uint8Array(await file.slice(offset, offset + chunkSize).arrayBuffer())
      signal.throwIfAborted()
      const reply = await write(offset, data)
      pending.delete(index)
      onProgress(reply.received_bytes)
    }))
    if (results.some(result => result.status === 'fulfilled')) backoff.progressed()
    const errors = results.flatMap(result => result.status === 'rejected' ? [result.reason] : [])
    if (!errors.length) continue
    for (const error of errors) if (!temporaryDeploymentFailure(error)) throw error
    width = 1
    await backoff.wait()
    const status = await retryDeploymentRequest(readStatus, backoff)
    if (status.status !== 'uploading') return
    const before = pending.size
    reconcile(status)
    if (pending.size < before) backoff.progressed()
  }
}
