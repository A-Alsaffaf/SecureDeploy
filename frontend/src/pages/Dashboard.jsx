import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import { fetchDashboard } from '../services/DashboardServices'
import { fetchAllProjects } from '../services/ProjectServices'
import { fetchAllScans } from '../services/ScanServices'
import ErrorList from '../components/ErrorList'
import ThreatPulse from '../components/ThreatPulse'
import StatusBadge from '../components/common/StatusBadge'

function Dashboard({ user }) {
  const [dashboard, setDashboard] = useState(null)
  const [loading, setLoading] = useState(true)
  const [errors, setErrors] = useState(null)
  const [reload, setReload] = useState(0)

  useEffect(() => {
    let active = true
    setLoading(true)
    setErrors(null)

    async function getDashboard() {
      try {
        const [response, projects, scans] = await Promise.all([
          fetchDashboard(),
          fetchAllProjects(),
          fetchAllScans(),
        ])
        if (active) setDashboard({ message: response.message, projects, scans })
      } catch (error) {
        if (active) setErrors(error.response?.data || 'Unable to load your dashboard. Please try again.')
      } finally {
        if (active) setLoading(false)
      }
    }

    getDashboard()
    return () => {
      active = false
    }
  }, [user.id, reload])

  if (loading) return <p role="status">Loading your dashboard...</p>
  if (errors) {
    return (
      <section className="page">
        <h1>Dashboard</h1>
        <ErrorList errors={errors} />
        <button className="btn" type="button" onClick={() => setReload(reload + 1)}>Try again</button>
      </section>
    )
  }

  const { projects, scans } = dashboard
  const latestScans = [...scans]
    .sort((first, second) => new Date(second.created_at) - new Date(first.created_at))
    .slice(0, 5)
  const activeScans = scans.filter((scan) => scan.status === 'queued' || scan.status === 'running')

  return (
    <>
      <h1>{dashboard.message || `Welcome ${user.username}!`}</h1>
      <section className="stack" aria-labelledby="dashboard-summary-title">
        <h2 id="dashboard-summary-title">Your overview</h2>
        <div className="grid-3">
          <p className="card stat"><span className="stat-label">Projects:</span> <span className="stat-value">{projects.length}</span></p>
          <p className="card stat"><span className="stat-label">Total scans:</span> <span className="stat-value">{scans.length}</span></p>
          <p className="card stat"><span className="stat-label">Queued or running scans:</span> <span className="stat-value">{activeScans.length}</span></p>
        </div>
      </section>

      <section className="stack" aria-labelledby="dashboard-projects-title">
        <div className="section-head">
          <h2 id="dashboard-projects-title">Your projects</h2>
          <p className="actions"><Link className="btn btn-p btn-s" to="/projects/new">Create project</Link>{' '}<Link className="btn btn-s" to="/projects">View projects</Link></p>
        </div>
        {projects.length === 0 ? (
          <p className="card empty">You have no projects yet. Create a project to get started.</p>
        ) : (
          <ul className="list-plain grid-3">
            {projects.map((project) => (
              <li key={project.id} className="card stack">
                <Link className="item-title" to={`/projects/${project.id}`}>{project.name}</Link>
                {project.description && <p className="muted">{project.description}</p>}
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="stack" aria-labelledby="dashboard-scans-title">
        <h2 id="dashboard-scans-title">Latest scans</h2>
        {latestScans.length === 0 ? (
          <p className="card empty">You have no scans yet. Open a project to start a scan.</p>
        ) : (
          <div className="table-wrap">
            <table className="t">
              <thead>
                <tr><th scope="col">Scan</th><th scope="col">Project</th><th scope="col">Level</th><th scope="col">Status</th><th scope="col">Score</th><th scope="col">Created</th></tr>
              </thead>
              <tbody>
                {latestScans.map((scan) => (
                  <tr key={scan.id}>
                    <td><Link to={`/scans/${scan.id}`}>Scan #{scan.id}</Link></td>
                    <td><Link to={`/projects/${scan.project}`}>{scan.project_name}</Link></td>
                    <td>{scan.level}</td>
                    <td><StatusBadge status={scan.status} /></td>
                    <td>{['completed', 'partial'].includes(scan.status) && scan.score != null ? `${scan.score}/100` : 'Not available'}</td>
                    <td className="muted"><time dateTime={scan.created_at}>{new Date(scan.created_at).toLocaleString()}</time></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <ThreatPulse />
    </>
  )
}

export default Dashboard
