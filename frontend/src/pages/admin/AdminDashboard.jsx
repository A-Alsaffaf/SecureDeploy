import { useEffect, useState } from 'react'
import { fetchAdminOverview } from '../../services/AnalyticsServices'
import ErrorList from '../../components/ErrorList'
import ScansPerDay from '../../components/ScansPerDay'
import SeverityBadge from '../../components/common/SeverityBadge'
import StatusBadge from '../../components/common/StatusBadge'

function AdminDashboard() {
  const [overview, setOverview] = useState(null)
  const [loading, setLoading] = useState(true)
  const [errors, setErrors] = useState(null)
  const [reload, setReload] = useState(0)

  useEffect(() => {
    let active = true
    setLoading(true)
    setErrors(null)

    async function getOverview() {
      try {
        const data = await fetchAdminOverview()
        if (active) setOverview(data)
      } catch (error) {
        if (active) setErrors(error.response?.data || 'Unable to load the admin dashboard. Please try again.')
      } finally {
        if (active) setLoading(false)
      }
    }

    getOverview()
    return () => {
      active = false
    }
  }, [reload])

  if (loading) return <p role="status">Loading the admin dashboard...</p>
  if (errors) {
    return (
      <section className="page">
        <h1>Admin dashboard</h1>
        <ErrorList errors={errors} />
        <button className="btn" type="button" onClick={() => setReload(reload + 1)}>Try again</button>
      </section>
    )
  }

  const rating = overview.average_feedback_rating
  const totalFindings = Object.values(overview.findings_by_severity).reduce((sum, count) => sum + count, 0)

  return (
    <>
      <h1>Admin dashboard</h1>
      <section className="stack" aria-labelledby="admin-totals-title">
        <h2 id="admin-totals-title">Platform totals</h2>
        <div className="grid-4">
          <p className="card stat"><span className="stat-label">Users:</span> <span className="stat-value">{overview.total_users}</span></p>
          <p className="card stat"><span className="stat-label">Projects:</span> <span className="stat-value">{overview.total_projects}</span></p>
          <p className="card stat"><span className="stat-label">Scans:</span> <span className="stat-value">{overview.total_scans}</span></p>
          <p className="card stat"><span className="stat-label">Average feedback rating:</span> <span className="stat-value">{rating > 0 ? `${rating.toFixed(1)} / 5` : 'No ratings yet'}</span></p>
        </div>
      </section>

      <div className="grid-2">
        <section className="stack" aria-labelledby="admin-status-title">
          <h2 id="admin-status-title">Scans by status</h2>
          {overview.total_scans === 0 ? <p className="card empty">No scans yet.</p> : (
            <table className="t">
              <thead>
                <tr><th scope="col">Status</th><th scope="col">Scans</th></tr>
              </thead>
              <tbody>
                {Object.entries(overview.scans_by_status).map(([status, count]) => (
                  <tr key={status}><td><StatusBadge status={status} /></td><td>{count}</td></tr>
                ))}
              </tbody>
            </table>
          )}
        </section>

        <section className="stack" aria-labelledby="admin-severity-title">
          <h2 id="admin-severity-title">Findings by severity</h2>
          {totalFindings === 0 ? <p className="card empty">No findings yet.</p> : (
            <table className="t">
              <thead>
                <tr><th scope="col">Severity</th><th scope="col">Findings</th></tr>
              </thead>
              <tbody>
                {Object.entries(overview.findings_by_severity).map(([severity, count]) => (
                  <tr key={severity}><td><SeverityBadge severity={severity} /></td><td>{count}</td></tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      </div>

      <section className="card stack" aria-labelledby="admin-trend-title">
        <h2 id="admin-trend-title">Scans per day</h2>
        <ScansPerDay days={overview.scans_per_day} />
      </section>
    </>
  )
}

export default AdminDashboard
