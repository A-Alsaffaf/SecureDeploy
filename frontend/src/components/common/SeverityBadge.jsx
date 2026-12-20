const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']

function SeverityBadge({ severity }) {
  const level = SEVERITIES.includes(severity) ? severity : 'info'
  return <span className={`badge sev-${level}`}>{severity}</span>
}

export default SeverityBadge
