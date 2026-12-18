import { uiText } from './i18n'
export type UpdateRelease = { tag: string; commit: string }
export type NodeUpdate = { status: string; reason?: string; package_source_node?: string }
export type UpdateBatch = { job: string; release: UpdateRelease; nodes: Record<string, NodeUpdate>; expires: number }
export type GroveUpdate = { job: null } | UpdateBatch

// The directory and update receipt refresh independently during a split.
export function updateForMembers(data: GroveUpdate | undefined, members: readonly string[]): UpdateBatch | undefined {
  if (!data?.job || !members.length) return
  const current = new Set(members)
  const nodes: UpdateBatch['nodes'] = {}
  for (const [id, row] of Object.entries(data.nodes)) {
    if (!current.has(id)) continue
    nodes[id] = row.package_source_node && !current.has(row.package_source_node)
      ? { ...row, package_source_node: undefined } : row
  }
  return Object.keys(nodes).length ? { ...data, nodes } : undefined
}

const terminal = new Set(['succeeded', 'failed', 'unsupported', 'expired'])
const labels: Record<string, string> = {
  get queued() { return uiText("等待更新") }, get downloading() { return uiText("正在获取安装包") }, get waiting_package() { return uiText("等待安装包") }, get waiting_grove() { return uiText("等待权限同步") },
  get installing() { return uiText("正在更新并重启") }, get succeeded() { return uiText("已更新") }, get failed() { return uiText("更新失败") }, get unsupported() { return uiText("需要手动处理") }, get expired() { return uiText("任务已过期") },
}
const reasons: Record<string, string> = {
  get waiting_node() { return uiText("恢复连接后会自动重试") }, get updater_missing() { return uiText("此节点需要先手动安装支持群组更新的版本") },
  get user_authorization_required() { return uiText("目标节点尚未同步当前 Grove 登录权限") },
  get native_install_required() { return uiText("需先通过原生安装器接管现有面板") }, get schema_change() { return uiText("此版本需要先迁移数据") },
  get already_current_unmanaged() { return uiText("版本已一致；自动更新功能尚未配置") },
  get installer_failed() { return uiText("安装未完成，请检查该节点的安装日志后重试") }, get installer_interrupted() { return uiText("安装中断，请核对节点状态后重试") },
  get installer_unavailable() { return uiText("无法启动安装器，请检查该节点的安装环境") }, get update_unavailable() { return uiText("暂时无法启动更新，可稍后重试") },
  get authorization_changed() { return uiText("管理员权限已变化，完成 Grove 同步后可重试") },
  get upgrade_from_older_panel() { return uiText("请在仍运行旧版的面板发起这次群组更新") },
  get authorization_denied() { return uiText("目标节点未认可当前 Grove 管理员，完成同步后可重试") },
  get update_conflict() { return uiText("目标节点正在处理其他更新，结束后可重试") },
  get grove_sync_pending() { return uiText("正在同步成员和管理员信息，将自动重试") },
  get installed_release_unknown() { return uiText("正在核对目标节点当前安装版本的签名") },
  get legacy_peer_unverified() { return uiText("正在同步发起端的 Grove 成员身份") }, get legacy_revision_mismatch() { return uiText("正在同步管理员信息") },
  get another_update() { return uiText("等待该节点的另一项更新结束") }, get running_commit_mismatch() { return uiText("重启后的版本不符，请核对该节点后重试") },
  get checking_package_sources() { return uiText("正在查找 GitHub 和 Grove 安装包") }, get fetching_from_grove() { return uiText("正在从 Grove 节点接收安装包") },
  get source_unavailable() { return uiText("暂未找到可用来源，将自动重试") },
}

export function updateProgress(row: NodeUpdate, expires: number, now = Date.now() / 1000): NodeUpdate {
  return expires <= now && !terminal.has(row.status) ? { status: 'expired' } : row
}

export function updatePresentation(row: NodeUpdate, packageSourceName?: string) {
  if (waitingForNode(row)) return { label: uiText("等待上线"), tone: 'amber', detail: reasons.waiting_node }
  if (row.reason === 'older_release') return { label: uiText("版本较新，已跳过"), tone: 'neutral', detail: '' }
  if (row.reason === 'installed_release_unknown') return { label: uiText("正在核对版本"), tone: 'amber', detail: reasons.installed_release_unknown }
  if (row.reason === 'member_removed') return { label: uiText("已离开 Grove"), tone: 'neutral', detail: '' }
  return { label: row.reason === 'already_current' || row.reason === 'already_current_unmanaged' ? uiText("已是目标版本") : labels[row.status] ?? uiText("等待确认"),
    tone: row.status === 'succeeded' ? 'green' : terminal.has(row.status) ? 'red' : 'amber',
    detail: row.status === 'downloading' && row.reason === 'fetching_from_grove' && packageSourceName
      ? uiText("正在从{0}接收安装包", packageSourceName)
      : terminal.has(row.status) && ['grove_sync_pending', 'legacy_peer_unverified', 'legacy_revision_mismatch'].includes(row.reason ?? '')
      ? uiText("权限同步未完成，连接恢复后可重试") : reasons[row.reason ?? ''] ?? '' }
}

export function updateNeedsAttention(row: NodeUpdate) {
  return ['failed', 'unsupported', 'expired'].includes(row.status) && !['older_release', 'member_removed'].includes(row.reason ?? '')
}

function waitingForNode(row: NodeUpdate) {
  return row.status === 'queued' && row.reason === 'waiting_node'
}

export function updateCounts(rows: readonly NodeUpdate[]) {
  return { succeeded: rows.filter(row => row.status === 'succeeded').length,
    attention: rows.filter(updateNeedsAttention).length,
    retryable: rows.filter(row => ['failed', 'expired'].includes(row.status)).length,
    waiting: rows.filter(waitingForNode).length,
    pending: rows.filter(row => !terminal.has(row.status) && !waitingForNode(row)).length }
}

export function updateCoversMembers(batch: UpdateBatch | undefined, members: readonly string[], release?: UpdateRelease) {
  return !!(batch && release && members.length && batch.release.commit === release.commit
    && members.every(id => batch.nodes[id]?.status === 'succeeded' || batch.nodes[id]?.reason === 'older_release'))
}
