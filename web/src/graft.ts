import { uiText } from './i18n'
import { api, type Session } from './api'

export type Endpoint = { name: string; realm: string; node: string }
export function post<T>(session: Session, url: string, body: object, signal?: AbortSignal) {
  return api<T>(url, { method: 'POST', headers: { 'X-CSRF-Token': session.csrf_token, 'Content-Type': 'application/json' },
    body: JSON.stringify(body), signal })
}

export function errorText(error: unknown) {
  return error instanceof Error ? error.message : uiText("连接已中断。")
}

export class MergeLink {
  private readonly control = new AbortController()
  constructor(readonly port: MessagePort) {}
  get signal() { return this.control.signal }
  close() {
    this.port.postMessage({ close: true })
    this.control.abort()
    this.port.close()
  }
}
