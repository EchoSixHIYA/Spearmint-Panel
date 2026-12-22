import { uiText } from './i18n'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import { ApiError, api, type Session } from './api'
import { useConsole } from './console-data'
import { bytes, Icon, Loading, Modal, Notice, Panel, Tabs } from './ui'
import { capturePaste, inputChunk, isPasteKey, pasteText } from './terminal-input'
import { allowNavigation, useUnsavedChanges } from './navigation-guard'
import '@xterm/xterm/css/xterm.css'
import './quick-ssh.css'

type Connection = { target: string; id: string; name: string; graftChannel?: string; loginAccount?: string }
type Exchange = { data: string; offset: number; sequence: number; ended: boolean }
type FileEntry = { name: string; path: string; directory: boolean; size: number; modified: number; version: string }
type Directory = { path: string; parent: string | null; items: FileEntry[]; next_offset: number | null; drives: string[] }
type FileChunk = { data: string; size: number; offset: number; version: string }
const RETRYABLE_EXCHANGE = new Set(['BUSY', 'OFFLINE', 'NO_ROUTE', 'ROUTE_LOST', 'TIMEOUT', 'UNAVAILABLE', 'PROTOCOL',
  'GROVE_SYNCHRONIZING', 'TERMINAL_IO'])

function encode(data: Uint8Array) {
  return btoa(String.fromCharCode(...data)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}
function decode(data: string) {
  return Uint8Array.from(atob(data.replaceAll('-', '+').replaceAll('_', '/')), character => character.charCodeAt(0))
}
function terminalError(failure: unknown) {
  if (failure instanceof ApiError) {
    if (failure.code === 'HOST_LOGIN_UNAVAILABLE') return uiText("目标节点未提供系统登录。")
    if (failure.code === 'TERMINAL_CLOSED') return uiText("终端会话已结束，请重新连接。")
    if (failure.code === 'UNSUPPORTED_METHOD' || failure.status === 404) return uiText("目标节点需要先通过 Grove 群组更新升级，才能打开快速 SSH。")
    if (failure.code === 'HOST_PERMISSION') return uiText("目标节点的运行账号没有访问该文件的权限。")
    if (failure.code === 'TERMINAL_IO') return uiText("目标节点暂时无法读写终端或文件。")
    if (failure.code === 'CONFLICT') return uiText("文件或会话状态已变化，请刷新后重试。")
    if (failure.code === 'DENIED') return uiText("请使用当前 Grove 的管理员账号，并确认目标节点仍在 Grove 中。")
    if (['OFFLINE', 'NO_ROUTE', 'ROUTE_LOST', 'TIMEOUT'].includes(failure.code ?? '')) return uiText("到目标节点的 Mesh 连接暂时不可用。")
  }
  return uiText("暂时无法完成操作，请检查节点连接后重试。")
}

function request<T>(connection: Connection, session: Session, action: string, body: object, signal?: AbortSignal) {
  return api<T>(`/peers/${connection.target}/terminal/${connection.id}/${action}`, {
    method: 'POST', headers: { 'X-CSRF-Token': session.csrf_token }, body: JSON.stringify(body),
    signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(20_000)]) : AbortSignal.timeout(20_000),
  })
}

export default function QuickSSH({ targetId, visible, onRetain }: { targetId: string; visible: boolean; onRetain: (keep: boolean) => void }) {
  const { networkNodes: listedNodes, session, onUnauthorized, grafts } = useConsole()
  const [connection, setConnection] = useState<Connection>()
  const [opening, setOpening] = useState(false)
  const [error, setError] = useState('')
  const selected = listedNodes.find(node => node.id === targetId && (!node.peer?.graft || node.peer.graft.management))
  const activeChannel = selected?.peer?.graft ? selected.peer.connection_id : undefined
  useEffect(() => {
    if (connection?.graftChannel && !grafts.error && connection.graftChannel !== activeChannel) {
      setConnection(undefined)
      setError(uiText("嫁接已断开或路径已变更，原会话已结束。"))
      onRetain(false)
    }
  }, [connection, activeChannel, grafts.error])
  const openingController = useRef<AbortController | null>(null)
  const autoStarted = useRef(false)
  useEffect(() => () => openingController.current?.abort(), [])
  useEffect(() => {
    if (selected && !autoStarted.current) {
      autoStarted.current = true
      void connect(selected)
    }
  }, [selected?.id])

  async function connect(node = selected) {
    if (!node || opening) return
    onRetain(true)
    setOpening(true); setError('')
    const controller = new AbortController()
    openingController.current = controller
    const next = { target: node.id, id: crypto.randomUUID().replaceAll('-', ''), name: node.name, graftChannel: node.peer?.graft ? node.peer.connection_id : undefined }
    try {
      const opened = await request<{ login_account?: string }>(next, session, 'open', { columns: 100, rows: 28 }, controller.signal)
      if (!controller.signal.aborted) setConnection({ ...next, loginAccount: opened.login_account })
      else void request(next, session, 'close', {}).catch(() => {})
    } catch (failure) {
      if (!controller.signal.aborted) {
        if (failure instanceof ApiError && failure.status === 401) onUnauthorized()
        else setError(terminalError(failure))
        onRetain(false)
      }
      void request(next, session, 'close', {}).catch(() => {})
    } finally {
      if (!controller.signal.aborted) setOpening(false)
    }
  }

  return <>
    {error && <Notice tone="amber">{error}</Notice>}
    {!connection ? <Panel>
      {opening && <Loading label={uiText("正在连接目标节点…")} />}
      <div className="button-row quick-ssh-connect">
        {selected && <strong>{selected.name}</strong>}
        <button className="btn btn-primary" disabled={!selected || opening} onClick={() => void connect()}>
          <Icon name="terminal" size={16} />{opening ? uiText("正在连接…") : uiText("打开终端")}
        </button>
      </div>
    </Panel> : <SSHWorkspace key={connection.id} connection={connection} visible={visible} close={() => {
      setConnection(undefined)
      onRetain(false)
    }} />}
  </>
}

function SSHWorkspace({ connection, visible, close }: { connection: Connection; visible: boolean; close: () => void }) {
  const [tab, setTab] = useState('terminal')
  const [started, setStarted] = useState(false)
  const [ended, setEnded] = useState(false)
  const items = [{ id: 'terminal', label: uiText("终端") }]
  if (connection.loginAccount) items.push({ id: 'login', label: uiText("系统登录") })
  items.push({ id: 'files', label: uiText("文件") })
  return <div className="quick-ssh-workspace">
    <Tabs label={uiText("终端工作区")} current={tab} onChange={id => {
      if (id === 'login') setStarted(true)
      setTab(id)
    }} items={items} />
    <div hidden={tab !== 'terminal'}>
      <ShellPane connection={connection} visible={visible && tab === 'terminal'} close={close} onEnd={() => setEnded(true)} />
    </div>
    {started && <div hidden={tab !== 'login'}>
      <SystemLogin parent={connection} visible={visible && tab === 'login'} close={() => { setStarted(false); setTab('terminal') }} />
    </div>}
    {!ended && <div hidden={tab !== 'files'}><FileBrowser connection={connection} visible={visible} /></div>}
  </div>
}

function SystemLogin({ parent, visible, close }: { parent: Connection; visible: boolean; close: () => void }) {
  const { session, onUnauthorized } = useConsole()
  const [connection, setConnection] = useState<Connection>()
  const [error, warn] = useState('')
  useEffect(() => {
    const controller = new AbortController()
    const next = { ...parent, id: crypto.randomUUID().replaceAll('-', '') }
    void request(next, session, 'open', { columns: 100, rows: 28, system_login: true }, controller.signal)
      .then(() => {
        if (!controller.signal.aborted) setConnection(next)
        else void request(next, session, 'close', {}).catch(() => {})
      }).catch(failure => {
        if (!controller.signal.aborted) {
          if (failure instanceof ApiError && failure.status === 401) onUnauthorized()
          else warn(terminalError(failure))
        }
        void request(next, session, 'close', {}).catch(() => {})
      })
    return () => controller.abort()
  }, [parent])
  return error ? <Notice tone="amber">{error} <button className="btn btn-secondary" onClick={close}>{uiText("关闭")}</button></Notice>
    : connection ? <ShellPane connection={connection} visible={visible} close={close} systemLogin />
      : <Loading label={uiText("正在连接目标节点…")} />
}

function ShellPane({ connection, visible, close, systemLogin, onEnd }: {
  connection: Connection; visible: boolean; close: () => void; systemLogin?: boolean; onEnd?: () => void
}) {
  const { session, onUnauthorized } = useConsole()
  const current = useRef({ session, onUnauthorized, onEnd })
  current.current = { session, onUnauthorized, onEnd }
  const container = useRef<HTMLDivElement>(null)
  const terminal = useRef<Terminal | null>(null)
  const [error, setError] = useState('')
  const [ended, setEnded] = useState(false)
  const [closing, setClosing] = useState(false)
  const [draft, setDraft] = useState<string>()
  const foreground = useRef(visible)
  const released = useRef(false)
  const closingRequest = useRef(false)
  foreground.current = visible

  function insert(text: string, confirmed = false) {
    if (!terminal.current || released.current || closingRequest.current || !foreground.current) return
    const value = pasteText(text)
    if (!confirmed && value.includes('\n') && !terminal.current.modes.bracketedPasteMode) {
      setDraft(value)
      return
    }
    setDraft(undefined)
    if (value) terminal.current.paste(value)
    terminal.current.focus()
  }

  async function pasteClipboard() {
    try { insert(await navigator.clipboard.readText()) }
    catch { if (foreground.current) setDraft('') }
  }

  async function closeSession() {
    if (closingRequest.current || !allowNavigation()) return
    if (released.current) { close(); return }
    closingRequest.current = true
    setClosing(true)
    try {
      await request(connection, session, 'close', {})
      released.current = true
      close()
    } catch (failure) {
      if (released.current) close()
      else if (failure instanceof ApiError && failure.status === 401) onUnauthorized()
      else setError(uiText("断开连接失败。{0}", terminalError(failure)))
    } finally { closingRequest.current = false; setClosing(false) }
  }

  useEffect(() => {
    if (!visible) { setDraft(undefined); return }
    if (draft !== undefined) return
    const frame = requestAnimationFrame(() => terminal.current?.focus())
    return () => cancelAnimationFrame(frame)
  }, [visible, draft !== undefined])

  useEffect(() => {
    const term = new Terminal({ cursorBlink: true, fontFamily: '"Courier Prime", Consolas, monospace', fontSize: 14,
      scrollback: 5000, theme: { background: '#102a24', foreground: '#e5f1e8', cursor: '#9dd7b5', selectionBackground: '#427661' } })
    const fit = new FitAddon()
    term.loadAddon(fit)
    const host = container.current!
    term.open(host)
    term.attachCustomKeyEventHandler(event => !isPasteKey(event))
    const paste = (event: ClipboardEvent) => capturePaste(event, insert)
    host.addEventListener('paste', paste, true)
    if (container.current?.clientWidth) fit.fit()
    terminal.current = term
    let stopped = false, offset = 0, sequence = 0, pending = '', inflight = '', failures = 0
    let timer: number | undefined
    let running = false
    const controller = new AbortController()
    const observer = new ResizeObserver(() => { if (!stopped && container.current?.clientWidth) fit.fit() })
    observer.observe(container.current!)
    const input = term.onData(data => {
      pending += data
      if (!running) schedule(0)
    })
    function schedule(delay: number) {
      window.clearTimeout(timer)
      if (!stopped) timer = window.setTimeout(() => void exchange(), delay)
    }
    async function exchange() {
      if (stopped || running) return
      running = true
      if (!inflight && pending) {
        inflight = inputChunk(pending)
        pending = pending.slice(inflight.length)
        sequence += 1
      }
      try {
        const output = await request<Exchange>(connection, current.current.session, 'exchange', { offset, sequence,
          data: encode(new TextEncoder().encode(inflight)), columns: Math.max(2, Math.min(500, term.cols)),
          rows: Math.max(2, Math.min(250, term.rows)) }, controller.signal)
        if (stopped) return
        if (failures) { failures = 0; setError('') }
        inflight = ''
        if (output.data) await new Promise<void>(resolve => term.write(decode(output.data), resolve))
        offset = output.offset
        if (output.ended) {
          stopped = true; setEnded(true); current.current.onEnd?.()
          if (!closingRequest.current) disconnect()
        } else schedule(pending || output.data ? 0 : foreground.current ? 80 : 1000)
      } catch (failure) {
        if (stopped) return
        if (failure instanceof ApiError && failure.status === 401) current.current.onUnauthorized()
        const transient = !(failure instanceof ApiError) || RETRYABLE_EXCHANGE.has(failure.code ?? '')
          || (!failure.code && failure.status >= 500)
        if (transient) {
          if (++failures >= 3) setError(failure instanceof ApiError && failure.code === 'TERMINAL_IO'
            ? uiText("目标节点暂时无法读写终端，正在重试…") : uiText("正在重连终端…"))
          schedule(Math.min(failures * 500, 2500))
        } else {
          setError(terminalError(failure)); stopped = true
          if (failure.code === 'TERMINAL_CLOSED') { released.current = true; setEnded(true); current.current.onEnd?.() }
        }
      } finally { running = false }
    }
    function disconnect() {
      if (released.current) return
      released.current = true
      const path = `/api/v1/peers/${connection.target}/terminal/${connection.id}/close`
      void fetch(path, { method: 'POST', credentials: 'same-origin', keepalive: true,
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': current.current.session.csrf_token }, body: '{}' }).catch(() => {})
    }
    window.addEventListener('pagehide', disconnect)
    schedule(0)
    return () => {
      stopped = true; controller.abort(); window.clearTimeout(timer)
      host.removeEventListener('paste', paste, true)
      input.dispose(); observer.disconnect(); terminal.current = null; term.dispose()
      window.removeEventListener('pagehide', disconnect); disconnect()
    }
  }, [connection])

  return <Panel className="quick-ssh-console" title={systemLogin ? connection.loginAccount + '@' + connection.name : uiText("{0} · 终端", connection.name)} action={<div className="button-row">
      <button type="button" className="btn btn-secondary" disabled={ended || closing} onClick={() => void pasteClipboard()}>
        <Icon name="copy" size={14} />{uiText("粘贴")}
      </button>
      <button className="btn btn-secondary" onClick={() => { terminal.current?.clear(); terminal.current?.focus() }}>{uiText("清屏")}</button>
      <button className="btn btn-secondary" disabled={closing} onClick={() => void closeSession()}>{ended ? uiText("关闭已结束的会话") : closing ? uiText("正在断开…") : uiText("断开连接")}</button>
    </div>}>
      {error && <Notice tone="amber">{error}</Notice>}
      {systemLogin && !ended && <p className="muted">{uiText("通过节点本机 SSH 登录系统账号，sudo 权限由目标系统决定。")}</p>}
      {!systemLogin && connection.loginAccount && <p className="muted">{uiText("需要 sudo 时，请切换到「系统登录」。")}</p>}
      {ended && !error && <p className="muted">{uiText("终端会话已结束。")}</p>}
      <div className="quick-ssh-terminal" ref={container} aria-label={uiText("{0} 交互终端", connection.name)} />
      {visible && !ended && draft !== undefined && <Modal title={uiText("粘贴到终端")} onClose={() => setDraft(undefined)}>
        <div className="stack">
          <p>{uiText("请核对要发送的内容。多行命令可能立即执行。")}</p>
          <textarea autoFocus className="input quick-ssh-editor" spellCheck={false} autoComplete="off"
            aria-label={uiText("粘贴到终端")} value={draft} onChange={event => setDraft(event.target.value)} />
          <div className="button-row">
            <button className="btn btn-secondary" onClick={() => setDraft(undefined)}>{uiText("取消")}</button>
            <button className="btn btn-primary" disabled={!pasteText(draft)} onClick={() => insert(draft, true)}>{uiText("确认粘贴")}</button>
          </div>
        </div>
      </Modal>}
    </Panel>
}

function FileBrowser({ connection, visible }: { connection: Connection; visible: boolean }) {
  const { session, onUnauthorized } = useConsole()
  const [listing, setListing] = useState<Directory>()
  const [path, setPath] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [progress, setProgress] = useState('')
  const [editor, setEditor] = useState<{ file: FileEntry; text: string; original: string }>()
  useUnsavedChanges(visible && !!editor && editor.text !== editor.original)
  const active = useRef(true)
  const uploadInput = useRef<HTMLInputElement>(null)
  useEffect(() => { active.current = true; return () => { active.current = false } }, [])

  async function files<T>(body: object) { return request<T>(connection, session, 'files', body) }
  async function perform(work: () => Promise<unknown>) {
    if (busy) return
    setBusy(true); setError('')
    try { await work() } catch (failure) {
      if (active.current) {
        if (failure instanceof ApiError && failure.status === 401) onUnauthorized()
        else setError(terminalError(failure))
      }
    } finally { if (active.current) { setBusy(false); setProgress('') } }
  }
  async function browse(next: string, offset = 0) {
    const result = await files<Directory>({ operation: 'list', path: next, offset })
    if (active.current) { setListing(result); setPath(result.path) }
    return result
  }
  useEffect(() => { void perform(() => browse('')) }, [connection.id])
  async function download(file: FileEntry, editing: boolean) {
    if (editing && file.size > 512 * 1024) { setError(uiText("文件较大，请下载后编辑并重新上传。")); return }
    const chunks: Uint8Array<ArrayBuffer>[] = []
    let offset = 0
    do {
      if (!active.current) return
      const part = await files<FileChunk>({ operation: 'read', path: file.path, version: file.version, offset })
      const data = decode(part.data)
      chunks.push(data); offset = part.offset
      setProgress(uiText("正在读取 {0} · {1} / {2}", file.name, bytes(offset), bytes(file.size)))
      if (!data.length) break
    } while (offset < file.size)
    const blob = new Blob(chunks)
    if (editing) {
      const data = await blob.arrayBuffer()
      try {
        if (editor && editor.text !== editor.original && !allowNavigation()) return
        const text = new TextDecoder('utf-8', { fatal: true }).decode(data)
        setEditor({ file, text, original: text })
      }
      catch { setError(uiText("文件不是 UTF-8 文本，请下载后使用对应工具编辑。")) }
    } else {
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a'); anchor.href = url; anchor.download = file.name; anchor.click()
      window.setTimeout(() => URL.revokeObjectURL(url), 30_000)
    }
  }
  async function upload(name: string, data: Blob, target?: FileEntry) {
    if (!listing) return
    const transfer = crypto.randomUUID().replaceAll('-', '')
    const separator = listing.path.includes('\\') ? '\\' : '/'
    const destination = target?.path ?? listing.path.replace(/[\\/]$/, '') + separator + name
    let result = await files<{ offset: number }>({ operation: 'begin', transfer, path: destination,
      size: data.size, version: target?.version ?? null })
    while (result.offset < data.size) {
      if (!active.current) return
      const offset = result.offset
      const chunk = new Uint8Array(await data.slice(offset, offset + 8192).arrayBuffer())
      result = await files({ operation: 'write', transfer, offset, data: encode(chunk) })
      setProgress(uiText("正在保存 {0} · {1} / {2}", name, bytes(result.offset), bytes(data.size)))
    }
    await files({ operation: 'finish', transfer })
    const refreshed = await browse(listing.path)
    if (editor?.file.path === destination) {
      const file = refreshed.items.find(item => item.path === destination) ?? { ...editor.file, size: data.size,
        version: (await files<FileChunk>({ operation: 'read', path: destination, offset: 0, version: null })).version }
      const text = await data.text()
      if (file && active.current) setEditor({ file, text, original: text })
    }
  }
  function navigate(event: FormEvent) { event.preventDefault(); void perform(() => browse(path)) }
  const entries = [...(listing?.items ?? [])].sort((a, b) => Number(b.directory) - Number(a.directory) || a.name.localeCompare(b.name))
  return <Panel className="quick-ssh-files" title={uiText("文件")} action={<div className="button-row">
    <button className="btn btn-secondary" disabled={busy || !listing?.parent} onClick={() => void perform(() => browse(listing!.parent!))}>{uiText("上一级")}</button>
    <button className="btn btn-secondary" disabled={busy} onClick={() => void perform(() => browse(listing?.path ?? ''))}>{uiText("刷新")}</button>
    <button className="btn btn-secondary" disabled={busy || !listing} onClick={() => uploadInput.current?.click()}>{uiText("上传文件")}</button>
    <input ref={uploadInput} type="file" hidden onChange={event => {
      const file = event.target.files?.[0]; event.target.value = ''
      if (file) void perform(async () => {
        const previous = listing?.items.find(item => item.name === file.name)
        if (previous && !window.confirm(uiText("覆盖 {0}？", file.name))) return
        await upload(file.name, file, previous)
      })
    }} />
  </div>}>
    <form className="quick-ssh-path" onSubmit={navigate}>
      <input className="input" aria-label={uiText("目标目录路径")} value={path} onChange={event => setPath(event.target.value)} />
      <button className="btn btn-secondary" disabled={busy}>{uiText("打开目录")}</button>
    </form>
    {!!listing?.drives.length && <div className="button-row quick-ssh-drives">{listing.drives.map(drive => <button key={drive} className="btn btn-secondary btn-small" disabled={busy}
      onClick={() => void perform(() => browse(drive))}>{drive}</button>)}</div>}
    {error && <Notice tone="amber">{error}</Notice>}
    {progress && <p className="muted" role="status">{progress}</p>}
    <div className={`quick-ssh-file-columns ${editor ? 'has-editor' : ''}`}>
    {editor && <div className="stack-small quick-ssh-edit-pane">
      <strong>{editor.file.path}</strong>
      <textarea className="input quick-ssh-editor" aria-label={uiText("文件内容")} value={editor.text} disabled={busy}
        onChange={event => setEditor({ ...editor, text: event.target.value })} spellCheck={false} />
      <div className="button-row"><button className="btn btn-primary" disabled={busy}
        onClick={() => void perform(() => upload(editor.file.name, new Blob([editor.text]), editor.file))}>{uiText("保存文件")}</button>
        <button className="btn btn-secondary" disabled={busy} onClick={() => { if (!editor || editor.text === editor.original || allowNavigation()) setEditor(undefined) }}>{uiText("关闭编辑")}</button></div>
    </div>}
    <div className="table-wrap quick-ssh-list"><table className="data-table"><thead><tr><th>{uiText("名称")}</th><th>{uiText("大小")}</th><th>{uiText("操作")}</th></tr></thead>
      <tbody>{entries.map(file => <tr key={file.path}>
        <td>{file.directory ? <button className="text-link quick-ssh-folder" disabled={busy}
          onClick={() => void perform(() => browse(file.path))}><Icon name="folder" size={16} />{file.name}</button> : file.name}</td>
        <td>{file.directory ? '—' : bytes(file.size)}</td>
        <td>{!file.directory && <div className="button-row">
          <button className="btn btn-secondary btn-small" disabled={busy} onClick={() => void perform(() => download(file, true))}>{uiText("编辑")}</button>
          <button className="btn btn-secondary btn-small" disabled={busy} onClick={() => void perform(() => download(file, false))}>{uiText("下载")}</button>
          <button className="btn btn-secondary btn-small" onClick={() => void navigator.clipboard.writeText(file.path).catch(() => setError(uiText("浏览器未允许复制路径。")))}>{uiText("复制路径")}</button>
        </div>}</td>
      </tr>)}</tbody></table>
      {listing && !entries.length && <p className="muted">{uiText("当前目录为空。")}</p>}
      {listing?.next_offset != null && <button className="btn btn-secondary" disabled={busy}
        onClick={() => void perform(() => browse(listing.path, listing.next_offset!))}>{uiText("下一页")}</button>}
    </div></div>
  </Panel>
}
