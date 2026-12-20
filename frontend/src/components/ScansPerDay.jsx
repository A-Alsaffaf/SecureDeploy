function ScansPerDay({ days }) {
  const total = days.reduce((sum, day) => sum + day.count, 0)
  if (total === 0) return <p className="muted">No scans in the last 30 days.</p>

  const highest = Math.max(...days.map((day) => day.count))
  const points = days.map((day, index) => ({
    day,
    x: 50 + (index / (days.length - 1)) * 500,
    y: 190 - (day.count / highest) * 160,
  }))
  const busyDays = days.filter((day) => day.count > 0)

  return (
    <>
      <p className="muted small">Scans started each day over the last 30 days, oldest to newest.</p>
      <svg className="chart" viewBox="0 0 600 240" width="100%" height="240" role="img" aria-labelledby="scans-per-day-title scans-per-day-description">
        <title id="scans-per-day-title">Scans per day</title>
        <desc id="scans-per-day-description">{total} scans over the last 30 days. Days with scans are also listed in the table below.</desc>
        <path className="chart-axis" d="M50 30 V190 H550" fill="none" stroke="currentColor" />
        <text x="10" y="35">{highest}</text>
        <text x="30" y="195">0</text>
        <polyline points={points.map((point) => `${point.x},${point.y}`).join(' ')} fill="none" stroke="currentColor" strokeWidth="2" />
        {points.map(({ day, x, y }) => (
          <circle key={day.date} cx={x} cy={y} r="3" fill="currentColor">
            <title>{`${day.date}: ${day.count} scans`}</title>
          </circle>
        ))}
        <text x="50" y="220">{days[0].date}</text>
        <text x="460" y="220">{days[days.length - 1].date}</text>
      </svg>
      <table className="t">
        <thead>
          <tr><th scope="col">Date</th><th scope="col">Scans</th></tr>
        </thead>
        <tbody>
          {busyDays.map((day) => (
            <tr key={day.date}>
              <td className="muted"><time dateTime={day.date}>{day.date}</time></td>
              <td>{day.count}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  )
}

export default ScansPerDay
