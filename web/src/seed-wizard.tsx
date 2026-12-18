import { uiText } from './i18n'
import { useEffect, useEffectEvent, useRef, useState, type FormEvent } from 'react'
import { ApiError, api, usePoll } from './api'
import { useConsole } from './console-data'
import { NetworkMap } from './network-map'
import { SeedGrowth } from './seed-growth'
import { Icon, Notice, Panel } from './ui'
import './seed-wizard.css'
import type { VoterStatus } from './grove-voters'

type Job = { source: string; id: string }
type Directory = { parent: string | null; writable: boolean; free: number | null; truncated: boolean;
  items: Array<{ name: string; path: string }> }
type ListenerSettings = { panel_bind: string; panel_port: number; mesh_bind: string; mesh_port: number }
type SeedView = { status: string; listeners?: ListenerSettings; fingerprint?: string; platform?: string; package?: { name: string; size: number; commit: string; host_services?: number; docker_authorization?: number };
  path?: string; directory?: Directory; install?: string; state?: string; origin?: string; node_id?: string; error?: string
  failed_stage?: string; failure_detail?: string; failure_phase?: string; failure_exit?: number; host_services_supported?: boolean; docker_authorization_supported?: boolean;
  mesh_firewall?: { status: string; address?: string; port?: number };
  voting_supported?: boolean; voting_requested?: boolean; voter_job?: string; voter_status?: string; voter_reason?: string }

const progress: Record<string, string> = {
  get 'host-check'() { return uiText("正在核对 SSH 主机身份…") }, get 'ssh-login'() { return uiText("正在检查系统环境") },
  get package() { return uiText("正在获取安装包") }, get reading() { return uiText("正在读取当前目录…") }, get installing() { return uiText("正在安装并启动") },
  get admitting() { return uiText("正在加入集群") },
  get 'awaiting-membership'() { return [uiText("正在重试"), uiText("Grove 入网"), uiText("安装已完成，目标节点正在后台重试入网。可稍后回来查看结果。")].join(" · ") },
}
const stages: Record<string, string> = {
  get 'host-check'() { return uiText("主机身份核对") }, get 'ssh-login'() { return uiText("SSH 登录与系统识别") }, get package() { return uiText("验包与部署入口探测") },
  get reading() { return uiText("目录读取") }, get installing() { return uiText("安装与启动") }, get admitting() { return uiText("Grove 入网") },
}
const problems: Record<string, string> = {
  get SEED_SSH() { return uiText("无法完成 SSH 连接。请核对地址、端口及发起节点的网络可达性。") },
  get SEED_SSH_AUTH() { return uiText("目标未接受 SSH 登录。请核对账号与凭据。") }, get SEED_HOST_KEY() { return uiText("SSH 主机指纹不一致，请核对目标身份。") },
  get SEED_LISTENER() { return uiText("无法应用监听设置，请检查目标网卡、端口占用和部署包版本。") },
  get SEED_SYSTEM() { return uiText("目标系统、架构或 SSH 账号不满足原生安装条件。") },
  get SEED_SYSTEM_ROOT() { return uiText("SSH 已连接，但使用的是 root 账号。当前 Linux 安装器需要专用普通账号，请换用该机器的普通账号重试。") },
  get SEED_SYSTEM_ARCH() { return uiText("已识别为 Linux，但此架构尚无对应部署包。目前支持 x86_64 和 ARM64。") },
  get SEED_SYSTEM_LIBC() { return uiText("目标需要 glibc 2.17 或以上。暂不支持 musl 系统（如 Alpine）。") },
  get SEED_SYSTEM_PROBE() { return uiText("SSH 已连接，但未取得完整的系统识别结果。请查看下方的识别回执。") },
  get SEED_LINUX_ACCOUNT() { return uiText("未能准备专用运行账号或 systemd 用户服务。请核对目标的安装条件，并选择 /opt 或普通账号可访问的安装目录。") },
  get SEED_PACKAGE() { return uiText("发起节点暂无对应系统和架构的可校验部署包。") },
  get SEED_PACKAGE_RELEASE() { return uiText("暂时无法获取与目标系统和架构兼容的签名发布。") },
  get SEED_PACKAGE_FETCH() { return uiText("发起节点暂时无法从 GitHub 或 Grove 成员取得并校验部署包，请稍后重试。") },
  get SEED_DIRECTORY() { return uiText("暂时无法读取该目录。") }, get SEED_INSTALL() { return uiText("安装器未确认服务启动。") }, get SEED_QUORUM() { return uiText("当前 Grove 多数成员未能完成入网。") },
  get SEED_WINDOWS_STAGING() { return uiText("目标 Windows 无法通过 SFTP 接收或解压部署包。请核对 SFTP 子系统和临时空间。") },
  get SEED_WINDOWS_PACKAGE() { return uiText("目标 Windows 无法运行原生播种入口。请核对部署包版本和目标的应用执行策略。") },
  get SEED_WINDOWS_TASK_PERMISSION() { return uiText("目标 SSH 账号无法注册 Windows 开机任务。请使用有权限的部署账号。") },
  get SEED_WINDOWS_TASK_CONFLICT() { return uiText("目标已存在同名计划任务，请检查现有 Spearmint 安装。") },
  get SEED_WINDOWS_PORT() { return uiText("目标 Windows 的面板端口已占用。") },
  get SEED_WINDOWS_STARTUP() { return uiText("Windows 计划任务已注册，面板未通过本地启动检查。") },
  get SEED_SERVICE() { return uiText("SSH 账号无法启用 Linux 用户服务的开机运行。") },
  get SEED_ENROLLMENT_RECEIPT() { return uiText("安装已完成，暂未确认目标节点已接收后台入网任务。") },
  get SEED_HOST_AUTHORIZATION() { return uiText("未能启用主机服务管理。请核对目标账号的 sudo 权限或管理员密码，也可关闭该选项仅安装普通面板。") },
  get SEED_HOST_PACKAGE() { return uiText("当前部署包尚不支持主机服务管理。请使用包含该能力的新版发布，或关闭此选项仅安装普通面板。") },
  get SEED_GROVE_STATE() { return uiText("面板正在等待 Grove 成员目录或签发状态同步。") },
  get SEED_SOURCE_OFFLINE() { return uiText("当前面板通过 Mesh 联系不上所选发起节点。") },
  get DENIED() { return uiText("请用当前 Grove 的管理员账号登录。发起节点也应是 Grove 的有效成员。") },
  get CONFLICT() { return uiText("Grove 管理员权限已变化，请刷新后重新开始播种。") },
  get UNSUPPORTED_METHOD() { return uiText("所选发起节点版本过旧，请先升级它。") },
  get NOT_FOUND() { return uiText("播种任务已过期、发起节点未配对或已重启。") },
}
const storageKey = 'spearmint-seed-wizard'
const failurePhases: Record<string, string> = {
  get system() { return uiText("SSH 系统识别") }, get account() { return uiText("准备 Linux 运行账号") },
  get target() { return uiText("目标系统预检") }, get transfer() { return uiText("部署包传输") }, get verify() { return uiText("验包与运行库检查") }, get install() { return uiText("安装器执行与启动检查") },
  get systemd() { return uiText("systemd 用户服务预检") }, get staging() { return uiText("临时目录检查") }, get 'staging-space'() { return uiText("临时空间检查") },
  get timeout() { return uiText("等待安装回执超时") }, get receipt() { return uiText("启动回执检查") }, get ssh() { return uiText("SSH 执行") },
}

function savedJob(sourceId?: string): Job | undefined {
  try {
    const saved = JSON.parse(sessionStorage.getItem(storageKey) || 'null')
    if (/^spm1-[a-f0-9]{64}$/.test(saved?.source) && /^[a-f0-9]{32}$/.test(saved?.id) && (!sourceId || saved.source === sourceId)) return saved
  } catch { /* Persistence is optional in restricted browsers. */ }
}

export function savedSeedSource() { return savedJob()?.source }

export function SeedWizard({ follow, sourceId }: { follow: (origin: string, nodeId?: string) => void; sourceId?: string }) {
  const { session, onUnauthorized, listedNodes, grove } = useConsole()
  const [job, setJob] = useState(() => savedJob(sourceId))
  const [source, setSource] = useState(job?.source ?? sourceId)
  const [view, setView] = useState<SeedView>()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [key, setKey] = useState(false)
  const [hostServices, setHostServices] = useState(true)
  const [hostPassword, setHostPassword] = useState('')
  const [voting, setVoting] = useState(false)
  const voters = usePoll<VoterStatus>('/grove/voters', onUnauthorized)
  const polling = useRef(false)

  async function request(target: Job, action: string, body: object = {}) {
    return api<SeedView>(`/grove/seed-wizard/${target.source}/${target.id}/${action}`, {
      method: 'POST', headers: { 'X-CSRF-Token': session.csrf_token }, body: JSON.stringify(body),
      signal: AbortSignal.timeout(20_000),
    })
  }

  function report(failure: unknown) {
    if (failure instanceof ApiError && failure.status === 401) onUnauthorized()
    else setError(failure instanceof ApiError && failure.code && problems[failure.code]
      || uiText("暂时无法取得发起节点的回执，请稍后重试。"))
  }

  const poll = useEffectEvent(async (target: Job) => {
    if (polling.current) return
    polling.current = true
    try { setView(await request(target, 'status')); setError('') } catch (failure) { report(failure) }
    finally { polling.current = false }
  })
  useEffect(() => {
    if (!job || busy || view && !progress[view.status] && view.voter_status !== 'pending' && !error) return
    const timer = window.setInterval(() => void poll(job), 1800)
    return () => window.clearInterval(timer)
  }, [job, view, busy, error])

  async function send(target: Job, action: string, body: object) {
    setBusy(true)
    setError('')
    try { setView(await request(target, action, body)) } catch (failure) { report(failure) }
    finally { setBusy(false) }
  }

  function remember(target?: Job) {
    setJob(target)
    try {
      if (target) sessionStorage.setItem(storageKey, JSON.stringify(target))
      else sessionStorage.removeItem(storageKey)
    } catch { /* The job still runs on the executing node. */ }
  }

  function start(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!source || busy) return
    const values = new FormData(event.currentTarget)
    const listeners = { panel_bind: String(values.get('panel_bind')).trim(), panel_port: Number(values.get('panel_port')),
      mesh_bind: String(values.get('mesh_bind')).trim(), mesh_port: Number(values.get('mesh_port')) }
    if (listeners.panel_port === listeners.mesh_port) {
      setError(uiText("网页面板和 Mesh 必须使用不同端口。"))
      return
    }
    const target = { source, id: crypto.randomUUID().replaceAll('-', '') }
    const connection = { listeners, host: String(values.get('host')).trim(), port: Number(values.get('port')), username: String(values.get('user')).trim(),
      secret: String(values.get('secret')), key, fingerprint: String(values.get('fingerprint')).trim() }
    const secret = event.currentTarget.elements.namedItem('secret') as HTMLInputElement | HTMLTextAreaElement
    secret.value = ''
    remember(target)
    void send(target, 'start', { connection })
  }

  const directory = view?.directory
  const browsing = view?.status === 'choose' || view?.status === 'reading' && !!directory
  const windowsPolicyBlocked = view?.status === 'failed' && view.platform === 'windows-amd64' && view.error === 'SEED_WINDOWS_PACKAGE'
    && view.failure_detail === 'version:exit=0x000011C7'
  const sourceName = listedNodes.find(node => node.id === source)?.name
  const progressLabel = view ? progress[view.status] : job ? uiText("正在读取播种状态…") : undefined
  function browse(path: string) { if (job) void send(job, 'directory', { path }) }

  return <Panel title={uiText("SSH 播种")} className="seed-wizard">
    <div className="stack">
      {!job && !sourceId && <><h3>{uiText("选择发起节点")}</h3><NetworkMap target={source} onPick={setSource} /></>}
      {(source || job) && <SeedGrowth status={view?.status} failedStage={view?.failed_stage}
        label={progressLabel} />}
      {source && <p className="muted">{uiText("发起节点 ·")} {sourceName || source}</p>}
      {!job && source && <form className="stack" onSubmit={start}>
        <div className="form-grid">
          <label className="field-label">{uiText("SSH 地址")}<input className="input" name="host" required maxLength={253} autoComplete="off" placeholder="192.168.1.20" /></label>
          <label className="field-label">{uiText("端口")}<input className="input" name="port" required type="number" min="1" max="65535" defaultValue="22" /></label>
          <label className="field-label">{uiText("用户名")}<input className="input" name="user" required maxLength={128} autoComplete="off" /></label>
          <label className="field-label">{uiText("登录方式")}<select className="input" value={key ? 'key' : 'password'} onChange={event => setKey(event.target.value === 'key')}>
            <option value="password">{uiText("密码")}</option><option value="key">{uiText("SSH 私钥")}</option></select></label>
        </div>
        {key ? <label className="field-label">{uiText("SSH 私钥")}<textarea className="input" name="secret" required maxLength={10500} rows={4} spellCheck={false} autoComplete="off" /></label>
          : <label className="field-label">{uiText("SSH 密码")}<input className="input" name="secret" type="password" autoComplete="new-password"
            placeholder={uiText("目标 SSH 允许空密码时可留空")} /></label>}
        <label className="field-label">{uiText("SSH 主机指纹（可选）")}<input className="input" name="fingerprint" maxLength={60} placeholder="SHA256:…" autoComplete="off" /></label>
        <details className="seed-listeners">
          <summary>{uiText("监听设置")}</summary>
          <div className="form-grid">
            <label className="field-label">{uiText("网页监听地址")}<input className="input" name="panel_bind" required maxLength={45} defaultValue="127.0.0.1" /></label>
            <label className="field-label">{uiText("网页面板端口")}<input className="input" name="panel_port" required type="number" min="1024" max="65535" defaultValue="18443" /></label>
            <label className="field-label">{uiText("Mesh 监听地址")}<input className="input" name="mesh_bind" maxLength={45} placeholder={uiText("自动选择网卡")} /></label>
            <label className="field-label">{uiText("Mesh 监听端口")}<input className="input" name="mesh_port" required type="number" min="1024" max="65535" defaultValue="18766" /></label>
          </div>
          <p className="muted tiny">{uiText("默认仅本机可访问网页。远程访问请填写目标网卡 IPv4 地址，0.0.0.0 会监听所有 IPv4 网卡。")} {uiText("使用节点自签名证书，浏览器可能提示不受信任。")}</p>
        </details>
        <div><button className="btn btn-primary" disabled={!grove.data?.issuer_retired}>{uiText("测试 SSH 连接")}</button></div>
        {!grove.data?.issuer_retired && <p className="muted">{uiText("自动播种需要可共同批准新节点的 Grove 多数成员。")}</p>}
      </form>}
      {job && view?.status === 'verify-host' && <Notice tone="amber" title={uiText("核对 SSH 主机指纹")}>
        <p>{uiText("请核对这是目标设备的指纹，再发送 SSH 登录凭据。")}</p><p><code>{view.fingerprint}</code></p>
        <button className="btn btn-secondary" disabled={busy} onClick={() => void send(job, 'verify', { fingerprint: view.fingerprint })}>{uiText("确认指纹并测试登录")}</button>
      </Notice>}
      {view?.platform && <dl className="facts"><div><dt>{uiText("目标系统")}</dt><dd>{view.platform}</dd></div>
        {view.listeners && <div><dt>{uiText("监听设置")}</dt><dd>{uiText("网页面板")} {view.listeners.panel_bind} · TCP {view.listeners.panel_port}
          {' / '}Mesh {view.listeners.mesh_bind || uiText("自动选择网卡")} · TCP {view.listeners.mesh_port}</dd></div>}
        {view.package && <div><dt>{uiText("部署包")}</dt><dd>{view.package.name}</dd></div>}</dl>}
      {job && browsing && directory && <div className="seed-directory stack-small">
        <div className="button-row"><button type="button" className="btn btn-secondary" disabled={busy || view.status === 'reading' || directory.parent == null}
          onClick={() => browse(directory.parent!)}><Icon name="arrow-left" size={15} />{uiText("上一级")}</button>
          <code className="seed-directory-path">{view.path || uiText("磁盘列表")}</code></div>
        <div className="seed-directory-list" aria-label={uiText("当前层级的目录")}>
          {directory.items.map(item => <button key={item.path} className="btn btn-secondary" type="button" disabled={busy || view.status === 'reading'}
            onClick={() => browse(item.path)}><Icon name="folder" size={16} />{item.name}<Icon name="arrow-right" size={14} /></button>)}
          {!directory.items.length && <p className="muted">{uiText("此处没有可进入的子目录。")}</p>}
        </div>
        {directory.truncated && <p className="muted">{uiText("此层显示前 100 个子目录。")}</p>}
        {view.path && <dl className="facts"><div><dt>{uiText("安装位置")}</dt><dd>{view.install}</dd></div><div><dt>{uiText("数据位置")}</dt><dd>{view.state}</dd></div>
          <div><dt>{uiText("可用空间")}</dt><dd>{directory.free == null ? uiText("未知") : `${(directory.free / 1024 ** 3).toFixed(1)} GiB`}</dd></div></dl>}
        {view.path && !directory.writable && <p className="error">{uiText("当前目录不可写或可用空间不足。")}</p>}
        {view.platform?.startsWith('linux') && <div className="stack">
          <label className="checkbox-row"><input type="checkbox" checked={hostServices} onChange={event => { setHostServices(event.target.checked); if (!event.target.checked) setHostPassword('') }} />{uiText("启用节点服务管理")}{view.docker_authorization_supported ? uiText("（系统服务和 Docker）") : ''}</label>
          <p className="muted tiny">{uiText("完成一次主机授权，之后可直接接管系统服务；目标已有并运行 Docker 时会一并授权容器管理。需要目标账号具备管理员权限，密码仅在安装期间使用。")}</p>
          {hostServices && !view.host_services_supported && <Notice tone="amber">{uiText("请先升级发起节点以自动完成主机授权；关闭此选项仍可播种普通面板。")}</Notice>}
          {hostServices && view.host_services_supported && !view.docker_authorization_supported && <Notice tone="amber">{uiText("请升级发起节点，以便播种时一并完成 Docker 授权。")}</Notice>}
          {hostServices && view.docker_authorization_supported && view.package?.docker_authorization !== 1 && <Notice tone="amber">{uiText("发起节点需要获取支持 Docker 授权的新版部署包。")}</Notice>}
          {hostServices && view.host_services_supported && view.package?.host_services !== 1 && <Notice tone="amber">{uiText("当前部署包尚不包含主机服务管理，需要包含此能力的新版发布。关闭此选项仍可播种普通面板。")}</Notice>}
          {hostServices && view.host_services_supported && <details><summary>{uiText("使用不同的主机管理员密码")}</summary><label className="field-label">{uiText("sudo 密码")}<input type="password" className="input" autoComplete="new-password" value={hostPassword} onChange={event => setHostPassword(event.target.value)} /></label></details>}
        </div>}
        <label className="checkbox-row"><input type="checkbox" checked={voting} disabled={!view.voting_supported || busy}
          onChange={event => setVoting(event.target.checked)} />{uiText("加入后参与 Grove 投票")}</label>
        {voting && <p className="muted tiny">{uiText("先同步权限，再自动取得新旧多数成员确认。适合长期在线的节点；关闭页面后仍会继续。")}</p>}
        {!view.voting_supported && <p className="muted tiny">{uiText("升级发起节点后，可在播种时设置投票资格。")}</p>}
        <div><button className="btn btn-primary" type="button" disabled={busy || view.status !== 'choose' || !directory.writable || !!(view.platform?.startsWith('linux') && hostServices && (!view.host_services_supported || view.package?.host_services !== 1 || view.docker_authorization_supported && view.package?.docker_authorization !== 1))}
          onClick={() => { const options = view.platform?.startsWith('linux') ? { host_services: hostServices, host_password: hostPassword } : {}; setHostPassword(''); void send(job, 'install', { path: view.path, voting, ...options }) }}>{uiText("安装到此位置")}</button></div>
      </div>}
      {view?.error && !progress[view.status] && <div className="seed-issue" data-status={view.status} role="alert">
        <strong>{view.status === 'failed' ? uiText("部署失败") : uiText("结果待确认")}</strong>
        <p>{problems[view.error] || uiText("播种操作尚未完成。")}{view.node_id && " " + uiText("节点 ID · {0}", view.node_id)}</p>
        <small>{[view.failed_stage && stages[view.failed_stage], view.error,
          view.failure_phase && (failurePhases[view.failure_phase] || view.failure_phase),
          view.failure_exit != null && uiText("退出码 {0}", view.failure_exit)].filter(Boolean).join(' · ')}</small>
        {view.failure_detail && <pre className="seed-failure-detail">{view.failure_detail}</pre>}
      </div>}
      {windowsPolicyBlocked && <Notice tone="amber" title={uiText("检查目标机的智能应用控制")}>
        {uiText("若目标机的代码完整性日志确认是智能应用控制拦截，请在目标机打开「Windows 安全中心 → 应用和浏览器控制 → 智能应用控制设置」，选择「关」。 关闭会对整台设备生效。完成后点击「开始新播种」。")}
      </Notice>}
      {error && <p className="error" role="alert">{error}</p>}
      {view?.mesh_firewall?.status === 'rule_unconfirmed' && <Notice tone="amber">
        {uiText("Windows 防火墙未找到匹配 Mesh 监听地址")} {view.mesh_firewall.address} {uiText("和 TCP")} {view.mesh_firewall.port} {uiText("的入站允许规则。请核对目标机的局域网入站规则。")}
      </Notice>}
      {view?.status === 'joined' && <Notice icon="check" title={uiText("Spearmint 已启动并加入 Grove")}>
        {view.voting_requested && <p>{voters.data?.voters.includes(view.node_id || '') ? uiText("已成为投票节点。") : view.voter_reason || uiText("正在同步权限并申请投票资格；完成后会自动更新，无需手动配对。")}</p>}
        {view.origin && <button className="btn btn-secondary" onClick={() => follow(view.origin!, view.node_id)}>{uiText("查看 Mesh 接入状态")}</button>}
      </Notice>}
      {job && !busy && (!view || !['installing', 'admitting'].includes(view.status)) &&
        <div><button className="btn btn-secondary" onClick={() => { remember(); setSource(sourceId ?? source); setError(''); setView(undefined) }}>{uiText("开始新播种")}</button></div>}
    </div>
  </Panel>
}
