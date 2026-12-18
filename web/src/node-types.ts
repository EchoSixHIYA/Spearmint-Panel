import { uiText } from './i18n'
export const nodeTypes = {
  generic: { get label() { return uiText("通用节点") }, icon: 'server' }, pc: { label: 'PC', icon: 'monitor' },
  laptop: { get label() { return uiText("笔记本") }, icon: 'laptop' }, workstation: { get label() { return uiText("工作站") }, icon: 'workstation' },
  server: { get label() { return uiText("服务器") }, icon: 'server' }, nas: { label: 'NAS', icon: 'hard-drive' },
  edge: { get label() { return uiText("边缘设备") }, icon: 'cpu' }, vm: { get label() { return uiText("虚拟机") }, icon: 'layers' },
} as const
export const nodeIcons = {
  get auto() { return uiText("跟随类型") }, get monitor() { return uiText("显示器") }, get laptop() { return uiText("笔记本") }, get workstation() { return uiText("工作站") }, get server() { return uiText("服务器") },
  get 'hard-drive'() { return uiText("存储设备") }, get cpu() { return uiText("芯片") }, get layers() { return uiText("虚拟机") }, get cloud() { return uiText("云节点") }, get smartphone() { return uiText("移动设备") },
} as const
export type NodeType = keyof typeof nodeTypes
export type NodeIcon = keyof typeof nodeIcons
export type NodeAppearance = { node_type: NodeType; icon: NodeIcon }
export type NodeProfile = NodeAppearance & { note: string }
export const isNodeType = (value: unknown): value is NodeType => typeof value === 'string' && Object.hasOwn(nodeTypes, value)
export const isNodeIcon = (value: unknown): value is NodeIcon => typeof value === 'string' && Object.hasOwn(nodeIcons, value)
export function nodeIcon(node: { local?: boolean; nodeType?: NodeType; icon?: NodeIcon }) {
  if (node.icon && node.icon !== 'auto' && isNodeIcon(node.icon)) return node.icon
  return !node.nodeType || node.nodeType === 'generic' ? node.local ? 'monitor' : 'server' : nodeTypes[node.nodeType].icon
}
