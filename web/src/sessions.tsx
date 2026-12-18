import { uiText } from './i18n'
import { useState } from 'react'
import { ApiError, api, type Session, timestamp, usePoll } from './api'
import { Badge, EmptyState, Icon, Loading, Modal, Notice, Panel } from './ui'

type SessionEntry = { id: string; created_at: number; last_seen: number; current: boolean }

export function Sessions({ session, onUnauthorized }: { session: Session; onUnauthorized: () => void }) {
  const { data, error } = usePoll<SessionEntry[]>('/sessions', onUnauthorized)
  const [pending, setPending] = useState<string>()
  const [failure, setFailure] = useState('')
  const [confirm, setConfirm] = useState<SessionEntry>()

  async function revoke(entry: SessionEntry) {
    setConfirm(undefined)
    setPending(entry.id)
    setFailure('')
    try {
      await api(`/sessions/${entry.id}`, {
        method: 'DELETE', headers: { 'X-CSRF-Token': session.csrf_token },
      })
      if (entry.current) onUnauthorized()
    } catch (reason) {
      if (reason instanceof ApiError && reason.status === 401) onUnauthorized()
      else if (reason instanceof ApiError && reason.code === 'REAUTHENTICATION_REQUIRED') {
        setFailure(uiText("请先用 Passkey 或动态验证码重新登录，再撤销会话。"))
      } else setFailure(uiText("暂时无法撤销该会话。"))
    } finally {
      setPending(undefined)
    }
  }

  return (
    <Panel title={uiText("登录中的会话")} action={<Badge tone="sage">{data?.length ?? '—'} {uiText("个会话")}</Badge>}>
      {(failure || error) && <Notice tone="amber">{failure || error}</Notice>}
      {!data && !error && <Loading label={uiText("正在读取会话…")} />}
      {data?.length === 0 && <EmptyState icon="monitor" title={uiText("没有其他会话")} />}
      <ul className="session-list">
        {data?.map((entry) => (
          <li className="session-row" key={entry.id}>
            <span className={`session-device ${entry.current ? 'current' : ''}`}><Icon name="monitor" size={24} /></span>
            <div className="session-information"><div><strong>{entry.current ? uiText("当前浏览器会话") : uiText("其他登录会话")}</strong>{entry.current && <Badge tone="green">{uiText("正在使用")}</Badge>}</div><p>{uiText("登录于")} {timestamp(entry.created_at)}</p><small>{uiText("最近活动")} {timestamp(entry.last_seen)}</small></div>
            <button className="btn btn-secondary btn-small" disabled={pending !== undefined} onClick={() => setConfirm(entry)}>
              {pending === entry.id ? uiText("撤销中…") : uiText("撤销")}
            </button>
          </li>
        ))}
      </ul>
      <Notice icon="shield-check">{uiText("撤销会话需要最近 5 分钟内通过 Passkey 或动态验证码验证身份。无法确认的会话，请在重新验证后及时撤销。")}</Notice>
      {confirm && <Modal title={confirm.current ? uiText("退出当前会话？") : uiText("撤销这个登录会话？")} onClose={() => setConfirm(undefined)}><p className="muted">{confirm.current ? uiText("你会退出当前控制台，需要重新登录才能继续。") : uiText("该会话将立即失去访问权限。其他登录会话不会受到影响。")}</p><div className="modal-actions"><button className="btn btn-secondary" onClick={() => setConfirm(undefined)}>{uiText("取消")}</button><button className="btn btn-danger" onClick={() => void revoke(confirm)}>{uiText("确认撤销")}</button></div></Modal>}
    </Panel>
  )
}
