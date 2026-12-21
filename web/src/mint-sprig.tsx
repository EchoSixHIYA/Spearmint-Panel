import { useId } from 'react'
import './mint-sprig.css'

const blades = [
  ['translate(319 192) rotate(14) scale(.8 .8)', '#c5eb98'],
  ['translate(283 248) rotate(-53) scale(-1 1)', '#92dfac'],
  ['translate(351 276) rotate(58) scale(1.06)', '#6ed8ab'],
] as const

const roots = [
  'M321 373C272 398 221 340 152 356S99 381 48 371',
  'M321 373C368 379 394 340 470 348S533 380 589 362',
  'M321 373C288 380 290 408 227 413S156 411 104 445',
  'M321 373C376 383 362 403 424 408S510 417 549 446',
  'M321 373C318 408 279 438 304 483',
] as const

const lights = [
  [48, 371, .72], [152, 356, .83], [104, 445, .9], [227, 413, 1.14],
  [304, 483, .82], [424, 408, .91], [470, 348, 1], [549, 446, .65], [589, 362, .77],
] as const

export function MintSprig() {
  const prefix = useId()
  const ref = (id: string) => '#' + prefix + id
  const paint = (id: string) => 'url(' + ref(id) + ')'
  return <div className="auth-paint" aria-hidden="true">
    <svg viewBox="0 0 640 528" fill="none" focusable="false">
      <defs>
        <linearGradient id={prefix + 'stem'} gradientUnits="userSpaceOnUse" x1="310" y1="130" x2="320" y2="374">
          <stop stopColor="#bfee90" /><stop offset=".76" stopColor="#74dca6" /><stop offset="1" stopColor="#f3ffd0" />
        </linearGradient>
        <radialGradient id={prefix + 'glow'}>
          <stop stopColor="#dcffc9" stopOpacity=".95" /><stop offset=".23" stopColor="#99ffbd" stopOpacity=".52" />
          <stop offset="1" stopColor="#78eaa6" stopOpacity="0" />
        </radialGradient>
        <linearGradient id={prefix + 'thread'}>
          <stop stopColor="#68eabe" stopOpacity="0" /><stop offset=".5" stopColor="#c1ffcf" />
          <stop offset="1" stopColor="#68eabe" stopOpacity="0" />
        </linearGradient>
        <g id={prefix + 'blade'}>
          <path d="M0 0C-70-37-56-117 0-166C60-103 60-34 0 0Z" />
          <path fill="#095b49" opacity=".24" d="M0 0Q-22-82 0-166C60-103 60-34 0 0Z" />
        </g>
        <g id={prefix + 'light'}>
          <circle r="24" fill={paint('glow')} opacity=".68" />
          <circle r="9.5" fill="#154939" stroke="#bbffd2" strokeOpacity=".53" />
          <circle r="4.6" fill="#eeffce" />
        </g>
      </defs>
      <circle cx="320" cy="222" r="200" stroke="#baf6ca" strokeOpacity=".14" />
      <ellipse cx="320" cy="374" rx="220" ry="58" fill={paint('glow')} opacity=".22" />
      <g stroke={paint('thread')}>
        <ellipse cx="320" cy="374" rx="271" ry="66" opacity=".3" />
        <ellipse cx="320" cy="374" rx="201" ry="47" opacity=".42" strokeDasharray="2 5" />
        <ellipse cx="320" cy="374" rx="114" ry="28" opacity=".62" />
        <ellipse cx="320" cy="374" rx="71" ry="16" opacity=".9" />
      </g>
      <g stroke="#9deac0" strokeWidth="1.5" strokeLinecap="round">
        {roots.map(d => <g key={d}>
          <path d={d} opacity=".55" />
          <path className="mint-signal" d={d} pathLength="100" stroke="#e7ffbc" opacity="0" />
        </g>)}
      </g>
      {lights.map(([x, y, scale]) =>
        <use key={x} transform={`translate(${x} ${y}) scale(${scale})`} href={ref('light')} />)}
      <g stroke={paint('stem')} strokeWidth="7" strokeLinecap="round">
        <path d="M321 373Q302 290 320 188M312 283Q304 259 280 246M313 321Q323 294 354 274" />
      </g>
      {blades.map(([transform, color]) => <g key={transform} transform={transform}>
        <use className="mint-blade" href={ref('blade')} fill={color} />
      </g>)}
      <ellipse cx="321" cy="374" rx="57" ry="19" fill={paint('glow')} />
      <ellipse cx="321" cy="374" rx="16" ry="4" fill="#f7ffce" />
    </svg>
  </div>
}
