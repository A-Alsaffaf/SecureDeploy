const STATUS_CLASSES = {
  queued: 'sev-info',
  running: 'sev-low',
  completed: 'st-ok',
  partial: 'sev-medium',
  timed_out: 'sev-medium',
  failed: 'sev-critical',
  skipped: 'sev-info',
}

function StatusBadge({ status, children }) {
  return <span className={`badge ${STATUS_CLASSES[status] || 'sev-info'}`}>{children ?? status}</span>
}

export default StatusBadge
