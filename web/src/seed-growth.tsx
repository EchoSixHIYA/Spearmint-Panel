import { uiText } from './i18n'
import { Icon } from './ui'
import './seed-growth.css'

const phases = [
  ['host-check', 'verify-host', 'ssh-login'],
  ['package', 'reading', 'choose'],
  ['installing'],
  ['admitting', 'awaiting-membership'],
]

function Seedling({ growth }: { growth: number }) {
  return <svg className="seedling" viewBox="0 0 110 76" aria-hidden="true" fill="none">
    <circle cx="55" cy="39" r="33" fill="#dbeedf" />
    <circle cx="55" cy="39" r="37" stroke="#98c6aa" strokeDasharray="1 5" strokeLinecap="round" />
    <path d="M8 61Q27 49 55 56T102 60" stroke="#8fbda0" strokeLinecap="round" />
    <path d="M13 65Q55 45 97 65Q56 74 13 65" fill="#b9dac0" />
    <ellipse cx="55" cy="62" rx="18" ry="2.5" fill="#8ec3a1" />
    <ellipse className={growth === 0 ? 'seed-grain' : undefined} cx="55" cy="57" rx="6" ry="4" transform="rotate(-26 55 57)" fill="#c69646" />
    {growth > 0 && <g strokeLinecap="round">
      <path className="seed-stem" d="M55 58Q53 49 55 41" stroke="#247050" strokeWidth="3" />
      <path className="leaf-left" d="M55 46Q36 47 33 31Q53 29 55 46" fill="#4a986c" />
      {growth >= 2 && <path className="leaf-right" d="M55 42Q56 24 77 25Q76 43 55 42" fill="#246b53" />}
      {growth >= 3 && <g>
        <path className="seed-stem" d="M55 43Q58 32 54 24" stroke="#247050" strokeWidth="3" />
        <path className="leaf-left" d="M56 31Q42 30 42 17Q56 18 56 31" fill="#79af60" />
      </g>}
      {growth === 4 && <g className="seed-flourish">
        <path d="M54 26Q52 12 65 9Q67 22 54 26" fill="#36865c" />
        <path d="M79 11v8m-4-4h8M25 36v6m-3-3h6" stroke="#b38430" strokeWidth="2" />
      </g>}
    </g>}
  </svg>
}

export function SeedGrowth({ status, failedStage, label }: {
  status?: string; failedStage?: string; label?: string
}) {
  const joined = status === 'joined'
  const stopped = status === 'failed' || status === 'uncertain'
  const stage = stopped ? failedStage : status
  const current = joined ? phases.length : phases.findIndex(items => items.includes(stage ?? ''))
  const waiting = status === 'uncertain' || status === 'awaiting-membership' || status === 'verify-host' || status === 'choose'
  const state = status === 'failed' ? 'failed' : waiting ? 'waiting' : label ? 'active' : 'idle'
  const labels = [uiText("连接主机"), uiText("准备部署"), uiText("安装启动"), uiText("Grove 入网")]

  return <div className="seed-growth" data-state={state}>
    <Seedling growth={current} />
    <div>
      <ol className="seed-steps">
        {labels.map((text, index) => <li key={index} className={index < current ? 'is-done' : undefined}
          aria-current={index === current ? 'step' : undefined}>
          <span>{index < current ? <Icon name="check" size={13} /> : index + 1}</span>{text}
        </li>)}
      </ol>
      <div className="seed-message" role="status" aria-atomic="true">{label}</div>
    </div>
  </div>
}
