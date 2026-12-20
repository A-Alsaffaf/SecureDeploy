import { useEffect, useState } from 'react'
import { fetchAdminOverview } from '../../services/AnalyticsServices'
import ErrorList from '../../components/ErrorList'
import ScansPerDay from '../../components/ScansPerDay'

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
      <section>
        <h1>Admin dashboard</h1>
        <ErrorList errors={errors} />
        <button type="button" onClick={() => setReload(reload + 1)}>Try again</button>
      </section>
    )
  }

  const rating = overview.average_feedback_rating
  const totalFindings = Object.values(overview.findings_by_severity).reduce((sum, count) => sum + count, 0)

  return (
    <>
      <h1>Admin dashboard</h1>
      <section aria-labelledby="admin-totals-title">
        <h2 id="admin-totals-title">Platform totals</h2>
        <p>Users: {overview.total_users}</p>
        <p>Projects: {overview.total_projects}</p>
        <p>Scans: {overview.total_scans}</p>
        <p>Average feedback rating: {rating > 0 ? `${rating.toFixed(1)} / 5` : 'No ratings yet'}</p>
      </section>

      <section aria-labelledby="admin-status-title">
        <h2 id="admin-status-title">Scans by status</h2>
        {overview.total_scans === 0 ? <p>No scans yet.</p> : (
          <table>
            <thead>
              <tr><th scope="col">Status</th><th scope="col">Scans</th></tr>
            </thead>
            <tbody>
              {Object.entries(overview.scans_by_status).map(([status, count]) => (
                <tr key={status}><td>{status}</td><td>{count}</td></tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section aria-labelledby="admin-severity-title">
        <h2 id="admin-severity-title">Findings by severity</h2>
        {totalFindings === 0 ? <p>No findings yet.</p> : (
          <table>
            <thead>
              <tr><th scope="col">Severity</th><th scope="col">Findings</th></tr>
            </thead>
            <tbody>
              {Object.entries(overview.findings_by_severity).map(([severity, count]) => (
                <tr key={severity}><td>{severity}</td><td>{count}</td></tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section aria-labelledby="admin-trend-title">
        <h2 id="admin-trend-title">Scans per day</h2>
        <ScansPerDay days={overview.scans_per_day} />
      </section>
    </>
  )
}

export default AdminDashboard
