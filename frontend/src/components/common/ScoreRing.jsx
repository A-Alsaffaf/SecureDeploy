import './ScoreRing.css'

const CIRCUMFERENCE = 2 * Math.PI * 40

function ScoreRing({ score }) {
  if (score == null) return null
  const band = score >= 80 ? 'ok' : score >= 50 ? 'medium' : 'low'
  const length = (Math.min(Math.max(score, 0), 100) / 100) * CIRCUMFERENCE

  return (
    <svg className={`score-ring score-ring-${band}`} width="96" height="96" viewBox="0 0 96 96" aria-hidden="true" focusable="false">
      <circle className="score-ring-track" cx="48" cy="48" r="40" />
      <circle
        className="score-ring-bar"
        cx="48"
        cy="48"
        r="40"
        strokeDasharray={`${length} ${CIRCUMFERENCE}`}
        transform="rotate(-90 48 48)"
      />
      <text className="score-ring-text" x="48" y="56" textAnchor="middle">{score}</text>
    </svg>
  )
}

export default ScoreRing
