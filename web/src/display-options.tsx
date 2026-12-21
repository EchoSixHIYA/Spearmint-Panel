import { useEffect, useState } from 'react'
import { term, useDisplay, saveLocale, type Concept, type DisplayLocale } from './i18n'
import './display-options.css'

export function DisplayOptions({ value, change }: { value: DisplayLocale; change: (v: DisplayLocale) => void }) {
  return <div className="locale-grid">
    <label className="field-label">{term('显示语言')}
      <select className="input" value={value.language} onChange={e => change({ ...value, language: e.target.value === 'en' ? 'en' : 'zh-CN' })}>
        <option value="zh-CN" lang="zh-CN">简体中文</option><option value="en" lang="en">English</option>
      </select>
    </label>
    <label className="field-label">{term('术语风格')}
      <select className="input" value={value.terminology} onChange={e => change({ ...value, terminology: e.target.value === 'botanical' ? 'botanical' : 'standard' })}>
        <option value="standard">{term('标准模式', value)}</option><option value="botanical">{term('花园模式', value)}</option>
      </select>
    </label>
    <div className="locale-preview" lang={value.language}>
      <span>{term('集群', value)} · {term('节点', value)} · {term('服务', value)}</span>
      {value.terminology === 'botanical' && <label><input type="checkbox" checked={value.showStandardTerms}
        onChange={e => change({ ...value, showStandardTerms: e.target.checked })} /> {term('显示标准术语提示', value)}</label>}
    </div>
  </div>
}

export function EntryLanguage() {
  const value = useDisplay()
  const [failed, warn] = useState(false)
  return <div className="entry-language">
    <select aria-label={term('显示语言')} value={value.language} onChange={e => {
      try { saveLocale({ ...value, language: e.target.value === 'en' ? 'en' : 'zh-CN' }); warn(false) }
      catch { warn(true) }
    }}>
      <option value="zh-CN" lang="zh-CN">简体中文</option><option value="en" lang="en">English</option>
    </select>
    {failed && <small role="alert">{value.language === 'en' ? 'Enable browser storage to save preferences.' : '请允许浏览器保存显示偏好。'}</small>}
  </div>
}

type Help = [Concept, string, string]
const general: Help[] = [
  ['集群', '共用账号、成员目录和投票规则。', 'Shares accounts, membership and voting rules.'],
  ['节点', '一台运行 Spearmint 的设备。', 'A device running Spearmint.'],
  ['服务', '一个受管理的程序或容器。', 'A managed program or container.'],
]
const governance: Help[] = [
  ['投票节点', '参与成员和账号变更表决。', 'Votes on membership and account changes.'],
  ['拆分集群', '将选定节点拆分为独立集群。', 'Moves selected nodes to an independent cluster.'],
  ['合并集群', '两侧共用一套身份和投票名单，无法通过开关撤销。', 'Unifies both clusters. A switch cannot undo this.'],
]
const help: Record<string, Help[]> = {
  governance,
  nodes: [['添加节点', '通过 SSH 安装并加入本集群。', 'Installs Spearmint over SSH and joins this cluster.'], ...governance],
  services: [
    ['服务组', '按自定义顺序管理多项服务。', 'Controls several services in a defined order.'],
    ['克隆服务', '保留源服务，创建独立副本。', 'Creates a copy and keeps the source service.'],
    ['取消登记', '结束管理。请先核对交接方式。', 'Ends management. Check handover options first.'],
  ],
  updates: [
    ['集群批量更新', '更新本集群内的节点。', 'Updates nodes in this cluster only.'],
  ],
  retirement: [
    ['退役节点', '仅移除选定节点的管理面板。', 'Removes the panel on the selected node.'],
    ['解散集群', '卸载本集群全部面板，保留业务和审计记录。', 'Removes every panel in this cluster. Keeps workloads and audit records.'],
  ],
  federation: [
    ['集群互联', '允许跨集群管理，可随时切断。', 'Allows cross-cluster management until disconnected.'],
    ['暂停互访', '结束经此路径建立的管理会话，服务继续运行。', 'Ends sessions on this path. Services keep running.'],
    governance[2],
  ],
  identity: [['集群管理员', '拥有本集群管理权限。', 'Can administer this cluster.']],
}

export function StandardTerms({ page }: { page: string }) {
  const settings = useDisplay()
  const [visible, show] = useState(false)
  const [pinned, pin] = useState(false)
  useEffect(() => { show(false); pin(false) }, [page, settings])
  if (settings.terminology !== 'botanical' || !settings.showStandardTerms) return null
  const rows = help[page] || (page === 'seeds' ? help.nodes : general)
  return <div className="term-reference" onMouseEnter={() => show(true)} onMouseLeave={() => show(false)}
    onBlur={() => { pin(false); show(false) }}
    onKeyDown={event => { if (event.key === 'Escape') { pin(false); show(false) } }}>
    <button type="button" className="icon-button" aria-label={term('显示标准术语提示')}
      aria-expanded={visible || pinned} aria-controls="standard-terms" onFocus={() => show(true)}
      onClick={() => { show(false); pin(!pinned) }}>?</button>
    <div id="standard-terms" role="tooltip" hidden={!visible && !pinned}>
      {rows.map(([key, zh, en]) => <div key={key}>
        <strong>{term(key)} · {term(key, { ...settings, terminology: 'standard' })}</strong>
        <div>{settings.language === 'en' ? en : zh}</div>
      </div>)}
    </div>
  </div>
}
