import { useId } from 'react'
import './mint-sprig.css'

// One blade, oriented from petiole (0, 0) to tip. Mirroring the blade keeps
// the side veins pointed outwards on both sides of the stem.
const blades = [
  ['translate(317 148) rotate(3) scale(.59 .69)', 'lime'],
  ['translate(298 200) rotate(-54) scale(-.87 .96)', 'spring'],
  ['translate(347 203) rotate(44) scale(.97 1.1)', 'spring'],
  ['translate(275 293) rotate(-76) scale(-1.08 1.14)', 'jade'],
  ['translate(362 290) rotate(74) scale(.97 1.04)', 'jade'],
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
        <linearGradient id={prefix + 'lime'} x1="0" y1="0" x2=".55" y2="1">
          <stop stopColor="#ffffca" /><stop offset=".5" stopColor="#c3ec90" /><stop offset="1" stopColor="#55b886" />
        </linearGradient>
        <linearGradient id={prefix + 'spring'} x1=".06" y1="0" x2=".76" y2="1">
          <stop stopColor="#e7ffa8" /><stop offset=".4" stopColor="#92e5a0" /><stop offset="1" stopColor="#208d71" />
        </linearGradient>
        <linearGradient id={prefix + 'jade'} x1="0" y1="0" x2=".73" y2="1">
          <stop stopColor="#b3f3b7" /><stop offset=".5" stopColor="#59cea0" /><stop offset="1" stopColor="#177466" />
        </linearGradient>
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
        <radialGradient id={prefix + 'dew'} cx=".65" cy=".8" r=".8">
          <stop stopColor="#e8ffdb" /><stop offset=".55" stopColor="#bffde2" stopOpacity=".2" />
          <stop offset="1" stopColor="#135440" stopOpacity=".5" />
        </radialGradient>
        <g id={prefix + 'drop'}>
          <circle r="5" fill={paint('dew')} stroke="#d4ffde" strokeWidth=".65" />
          <circle cx="-1.5" cy="-1.8" r="1.25" fill="#fff" />
        </g>
        <g id={prefix + 'blade'}>
          <path stroke="#c2ffcb" strokeWidth="1" strokeOpacity=".42" strokeLinejoin="round"
            d="M0 0Q-26-6-36-23L-31-22Q-44-33-46-49L-41-45Q-50-61-48-75L-44-70
               Q-47-88-41-101L-39-95Q-38-110-29-123L-28-117Q-20-137-10-146L-10-141
               Q-1-151 5-166Q10-149 19-137L19-142Q30-128 33-112L35-117Q43-102 42-86L46-90
               Q51-74 46-58L51-61Q50-45 41-32L47-35Q40-18 24-11L29-11Q17-2 0 0Z" />
          <path fill="#055845" opacity=".26" d="M0 0C6-53-19-74 5-166Q10-149 19-137L19-142Q30-128 33-112L35-117Q43-102 42-86L46-90Q51-74 46-58L51-61Q50-45 41-32L47-35Q40-18 24-11L29-11Q17-2 0 0Z" />
          <path fill="#efffc5" opacity=".13" d="M0-20Q-18-27-34-46Q-22-29 0-31ZM-2-44Q-25-54-39-72Q-26-60-3-55ZM-5-70Q-28-90-33-100Q-16-86-5-82ZM-6-96Q-14-105-22-121Q-12-110-5-106Z" />
          <path stroke="#edffe2" opacity=".35" strokeWidth=".9" strokeLinecap="round" fill="none"
            d="M-12-25L-24-28M-15-51L-29-53M-21-56L-28-70M-18-81L-32-85M13-31L29-35M14-58L32-66M17-61L23-77M12-88L28-98M7-116L15-122" />
          <path stroke="#eeffd1" opacity=".57" strokeWidth="1.45" strokeLinecap="round" fill="none"
            d="M0-19Q-19-26-32-44M-2-44Q-24-53-38-71M-5-70Q-24-84-33-100M-6-97Q-17-106-22-121M-3-124L-10-137
               M0-20Q24-34 38-55M-2-45Q24-62 36-82M-5-71Q17-87 27-110M-5-97Q11-115 16-131M-2-125L7-143" />
          <path fill="#f0ffcb" opacity=".92" d="M-1.6 0C3-49-19-78 5-163C-14-78 7-49 1.6 0Z" />
        </g>
        <g id={prefix + 'light'}>
          <circle r="24" fill={paint('glow')} opacity=".68" />
          <circle r="9.5" fill="#154939" stroke="#bbffd2" strokeOpacity=".53" />
          <circle r="4.6" fill="#eeffce" />
        </g>
      </defs>
      <g stroke="#a8e7bc" strokeWidth=".9">
        <circle cx="320" cy="236" r="196" opacity=".17" />
        <circle cx="320" cy="236" r="213" opacity=".35" strokeDasharray="1 9" />
        <path d="M112 278A213 213 0 0 1 216 50M422 49A213 213 0 0 1 531 207" opacity=".32" />
      </g>
      <g opacity=".46" stroke="#caefb2" strokeWidth=".9" strokeDasharray="1 7">
        <path d="M90 239Q43 283 48 371M500 167Q596 236 589 362" />
        <path d="M104 445Q210 485 304 483T549 446M152 356L227 413 304 483 424 408 470 348" />
      </g>
      <g fill="#dcffc6">
        <path d="M145 104q1 11 10 12-9 1-10 12-1-11-10-12 9-1 10-12M500 158q1 8 8 9-7 1-8 9-1-8-8-9 7-1 8-9" />
        <circle cx="438" cy="59" r="3" /><circle cx="94" cy="190" r="2" /><circle cx="554" cy="272" r="2.5" />
        <circle cx="248" cy="51" r="2" /><circle cx="87" cy="290" r="3" /><circle cx="395" cy="108" r="1.7" />
      </g>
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
      <g fill={paint('stem')}>
        <path d="M317 375C291 276 357 225 310 125L315 124C363 224 298 271 325 375Z" />
        <path d="M311 325Q300 300 269 293L270 290Q300 295 314 318ZM312 335Q326 302 366 286L367 290Q335 304 314 340Z" />
        <path d="M323 232Q317 211 292 198L294 195Q316 203 326 223ZM323 246Q328 218 351 197L354 199Q332 222 326 249Z" />
      </g>
      {blades.map(([transform, shade]) => <g key={transform} transform={transform}>
        <use className="mint-blade" href={ref('blade')} fill={paint(shade)} />
      </g>)}
      <g className="mint-dew">
        <use href={ref('drop')} transform="translate(417 160) scale(1.32)" />
        <use href={ref('drop')} transform="translate(434 151) scale(.63)" />
        <use href={ref('drop')} transform="translate(162 278) scale(1.5)" />
        <use href={ref('drop')} transform="translate(227 133) scale(.78)" />
      </g>
      <ellipse cx="321" cy="374" rx="57" ry="19" fill={paint('glow')} />
      <ellipse cx="321" cy="374" rx="16" ry="4" fill="#f7ffce" />
    </svg>
  </div>
}
