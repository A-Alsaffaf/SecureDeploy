import { Link } from 'react-router'

function ScoreTrend({ scans }) {
  const scoredScans = scans
    .filter((scan) => ['completed', 'partial'].includes(scan.status) && Number.isFinite(scan.score))
    .sort((first, second) => new Date(first.created_at) - new Date(second.created_at))

  if (scoredScans.length === 0) return <p className="muted">No completed or partial scans with scores yet.</p>

  const points = scoredScans.map((scan, index) => ({
    scan,
    x: scoredScans.length === 1 ? 300 : 50 + (index / (scoredScans.length - 1)) * 500,
    y: 190 - (scan.score / 100) * 160,
  }))

  return (
    <>
      <p className="muted small">Security scores from 0 to 100, ordered from oldest to newest scan. Higher scores are better.</p>
      <p className="muted small">Only completed and partial scans with scores are plotted. Partial scans may have incomplete coverage.</p>
      {scoredScans.length === 1 && <p className="muted small">One scored scan is available. Run another scan to see a trend.</p>}
      <svg className="chart" viewBox="0 0 600 240" width="100%" height="240" role="img" aria-labelledby="score-trend-title score-trend-description">
        <title id="score-trend-title">Project security score trend</title>
        <desc id="score-trend-description">{scoredScans.length} scored scans, oldest to newest. Each point links to its scan. All scan details are also listed in the history table.</desc>
        <path className="chart-axis" d="M50 30 V190 H550" fill="none" stroke="currentColor" />
        <text x="10" y="35">100</text>
        <text x="20" y="115">50</text>
        <text x="30" y="195">0</text>
        {points.length > 1 && <polyline points={points.map((point) => `${point.x},${point.y}`).join(' ')} fill="none" stroke="currentColor" strokeWidth="2" />}
        {points.map(({ scan, x, y }) => (
          <Link key={scan.id} to={`/scans/${scan.id}`} aria-label={`Scan ${scan.id}: ${scan.score} out of 100, ${scan.status}`}>
            <circle cx={x} cy={y} r="4" fill="currentColor">
              <title>{`Scan #${scan.id}: ${scan.score}/100 (${scan.status})`}</title>
            </circle>
          </Link>
        ))}
        <text x="50" y="220">Oldest</text>
        <text x="500" y="220">Newest</text>
      </svg>
    </>
  )
}

export default ScoreTrend
