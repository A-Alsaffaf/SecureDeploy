import './Logo.css'

const GEAR = 'M27.42 8.95 L27.98 3.78 L36.02 3.78 L36.58 8.95 A23.5 23.5 0 0 1 45.06 12.46 L49.11 9.21 L54.79 14.89 L51.54 18.94 A23.5 23.5 0 0 1 55.05 27.42 L60.22 27.98 L60.22 36.02 L55.05 36.58 A23.5 23.5 0 0 1 51.54 45.06 L54.79 49.11 L49.11 54.79 L45.06 51.54 A23.5 23.5 0 0 1 36.58 55.05 L36.02 60.22 L27.98 60.22 L27.42 55.05 A23.5 23.5 0 0 1 18.94 51.54 L14.89 54.79 L9.21 49.11 L12.46 45.06 A23.5 23.5 0 0 1 8.95 36.58 L3.78 36.02 L3.78 27.98 L8.95 27.42 A23.5 23.5 0 0 1 12.46 18.94 L9.21 14.89 L14.89 9.21 L18.94 12.46 A23.5 23.5 0 0 1 27.42 8.95 Z'
const SHIELD = 'M32 21.5 L41 24.9 V31.6 C41 37.4 37.2 41.9 32 43.4 C26.8 41.9 23 37.4 23 31.6 V24.9 Z'

function ShieldMark({ status }) {
  if (status === 'partial') {
    return (
      <>
        <path className="sd-mark" d="M32 26.6V32.4" />
        <circle className="sd-dot" cx="32" cy="36.6" r="1.6" />
      </>
    )
  }
  if (status === 'failed') return <path className="sd-mark" d="M28.6 28.6L35.4 35.4M35.4 28.6L28.6 35.4" />
  return <path className="sd-mark" d="M27.6 32.4 L30.9 35.6 L36.6 29.6" />
}

function Logo({ size = 26, spin = false, status }) {
  const classes = ['sd-logo']
  if (spin) classes.push('spin-slow')
  if (status) classes.push(`st-${status}`)

  return (
    <svg className={classes.join(' ')} width={size} height={size} viewBox="0 0 64 64" aria-hidden="true" focusable="false">
      <g className="sd-gear">
        <path className="sd-gear-fill" d={GEAR} strokeWidth="1.2" strokeLinejoin="round" />
      </g>
      <circle className="sd-hole" cx="32" cy="32" r="17.5" />
      <g className="sd-shield">
        <path className="sd-shield-fill" d={SHIELD} />
        <ShieldMark status={status} />
      </g>
    </svg>
  )
}

export default Logo
