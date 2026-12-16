import { api, ApiError, type Session } from './api'
import { panelOrigin } from './personal'

export type Endpoint = { name: string; realm: string; node: string }
export type Shared = { id: string; name: string; state: string; at: number | null }
type Plan = { name: string; kind: 'package' | 'docker'; options: Record<string, unknown>; command: string; fingerprint: string;
  clone: { node: string; service: string; platform: string; autostart: boolean; config_path?: string } }
export type Offer = Plan & { job: string; size: number; sha256?: string }
type Progress = { status: string; phase: string; received?: number[]; error?: string; readiness_result?: {status: string} }
type Part = { data: string; sha256: string }
const wait = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))
const chunk = 256 * 1024
const path = '/peers/local/service-deployment/'
const fresh = () => crypto.randomUUID().replaceAll('-', '')

export function post<T>(session: Session, url: string, body: object, signal?: AbortSignal) {
  return api<T>(url, { method: 'POST', headers: { 'X-CSRF-Token': session.csrf_token, 'Content-Type': 'application/json' },
    body: JSON.stringify(body), signal })
}

export function panel(value: string) {
  const url = panelOrigin(value.trim().replace(/\/$/, ''))
  if (url === location.origin) throw Error('请选择另一个 Grove 的面板。')
  return url
}

export function errorText(error: unknown) {
  return error instanceof Error ? error.message : '连接已中断。'
}

async function retry<T>(run: () => Promise<T>, signal: AbortSignal) {
  for (let attempt = 0; ; attempt++) {
    signal.throwIfAborted()
    try { return await run() }
    catch (error) {
      if (attempt === 4 || error instanceof ApiError && !['BUSY', 'TIMEOUT'].includes(error.code || '')) throw error
      await wait(300 * 2 ** attempt)
    }
  }
}

// The browser link cannot proxy an API path or an arbitrary job. The only
// readable bytes belong to the one export the local operator explicitly offered.
export class Graft {
  readonly control = new AbortController()
  private response?: { id: string; done: (part: Part) => void; fail: (error: Error) => void }
  private offered?: Offer
  private packing = false
  private reading = false
  last = Date.now()
  constructor(readonly port: MessagePort, readonly origin: string, readonly session: Session) {}
  get signal() { return this.control.signal }
  close() {
    this.port.postMessage({ close: true })
    this.control.abort()
    this.port.close()
    this.response?.fail(Error('连接已关闭。'))
    void this.release()
  }
  async release() {
    const job = this.offered?.job
    this.offered = undefined
    if (job) await post(this.session, '/service-exports/close', { job }).catch(() => {})
  }
  async offer(service_id: string) {
    if (this.packing || this.offered) throw Error('请先结束上一项迁移。')
    this.packing = true
    const job = fresh()
    try {
      const plan = await post<Plan>(this.session, path + 'clone-plan', { service_id }, this.signal)
      const offer: Offer = { ...plan, job, size: 0 }
      if (plan.kind === 'package') {
        type Snapshot = { status: string; size: number; sha256: string; error?: string }
        let progress = await post<Snapshot>(this.session, '/service-exports/open', { service_id, job, fingerprint: plan.fingerprint }, this.signal)
        while (progress.status === 'packing') {
          await wait(600)
          progress = await retry(() => post<Snapshot>(this.session, '/service-exports/status', { job }, this.signal), this.signal)
        }
        if (progress.status !== 'ready') throw Error(progress.error || '源服务打包失败。')
        offer.size = progress.size
        offer.sha256 = progress.sha256
      }
      this.signal.throwIfAborted()
      this.offered = offer
      const { name, kind, command, options, clone, size, sha256, fingerprint } = offer
      this.port.postMessage({ offer: { name, kind, command, options, clone, size, job, sha256, fingerprint } })
    } catch (error) {
      await post(this.session, '/service-exports/close', { job }).catch(() => {})
      throw error
    } finally { this.packing = false }
  }
  async transferMessage(data: { read?: number; job?: string; id: string; part?: Part; error?: string; finish?: boolean }) {
    if (this.response && this.response.id === data.id) {
      if (data.part) this.response.done(data.part)
      else this.response.fail(Error(data.error || '分块未收到。'))
    }
    if (!this.offered || this.offered.job !== data.job) return
    if (data.finish) { await this.release(); return }
    if (this.reading || typeof data.read !== 'number' || data.read % chunk || data.read < 0 || data.read >= this.offered.size) return
    this.reading = true
    try {
      const part = await post<Part>(this.session, '/service-exports/read', { job: this.offered.job, offset: data.read }, this.signal)
      if (this.offered?.job === data.job) this.port.postMessage({ id: data.id, part })
    } catch (error) { this.port.postMessage({ id: data.id, error: errorText(error) }) }
    finally { this.reading = false }
  }
  private async read(job: string, offset: number) {
    const id = fresh()
    let timeout: ReturnType<typeof setTimeout> | undefined
    try {
      return await new Promise<Part>((done, fail) => {
        this.response = { id, done, fail }
        timeout = setTimeout(() => fail(Error('等待分块超时。')), 12000)
        this.port.postMessage({ id, read: offset, job })
      })
    } finally { clearTimeout(timeout); this.response = undefined }
  }
  async receive(offer: Offer, name: string, progress: (text: string) => void) {
    const { size, clone, command, kind, options, sha256 } = offer
    const job = fresh()
    const send = (action: string, values: object) => post<Progress>(this.session, path + action, { job, ...values }, this.signal)
    let uploading = false
    try {
      const caps = await post<{ platform: string }>(this.session, path + 'capabilities', {}, this.signal)
      if (!caps.platform || caps.platform !== clone.platform) throw Error('两台机器需要相同的操作系统和处理器架构。')
      if ((kind !== 'package' && kind !== 'docker') || !Number.isSafeInteger(size) || size < 0 ||
          (kind === 'package' ? !size || !/^[a-f0-9]{64}$/.test(sha256 || '') : size !== 0)) throw Error('迁移清单不完整。')
      const initial = await send('begin', { name, clone, command, kind, options, size, version: null, service_id: null,
        filename: size ? 'clone.zip' : '', sha256 })
      uploading = true
      const received = new Set(initial.received)
      for (let offset = 0; offset < size; offset += chunk) {
        if (received.has(offset / chunk)) continue
        const part = await retry(() => this.read(offer.job, offset), this.signal)
        const bytes = Uint8Array.from(atob(part.data.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0))
        if (bytes.length !== Math.min(chunk, size - offset)) throw Error('分块长度异常。')
        await retry(() => api('/peers/local/service-deployment-upload/' + job + '?offset=' + offset, {
          method: 'PUT', headers: { 'X-CSRF-Token': this.session.csrf_token, 'X-Chunk-SHA256': part.sha256 },
          body: bytes, signal: this.signal }), this.signal)
        progress('传输代码与配置 · ' + Math.floor((offset + bytes.length) * 100 / size) + '%')
      }
      uploading = false
      let result = await send('launch', {})
      while (!['succeeded', 'cancelled', 'failed'].includes(result.status)) {
        progress(result.phase); await wait(1200)
        result = await retry(() => send('status', {}), this.signal)
      }
      if (result.status !== 'succeeded' || result.readiness_result?.status !== 'ready')
        throw Error(result.error || '尚未确认目标服务就绪，请核对部署记录。')
      progress('目标服务已就绪。源服务保持原状。')
    } finally {
      this.port.postMessage({ finish: true, job: offer.job })
      if (uploading) await post(this.session, path + 'cancel', { job }).catch(() => {})
    }
  }
}
