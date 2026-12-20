import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router'
import { fetchOneProject } from '../../services/ProjectServices'
import { fetchProjectScans } from '../../services/ScanServices'
import ErrorList from '../../components/ErrorList'
import ScoreTrend from '../../components/ScoreTrend'
import StatusBadge from '../../components/common/StatusBadge'

function ProjectDetails() {
  const { projectId } = useParams()
  const [project, setProject] = useState(null)
  const [scans, setScans] = useState([])
  const [loading, setLoading] = useState(true)
  const [errors, setErrors] = useState(null)
  const [reload, setReload] = useState(0)

  useEffect(() => {
    let active = true
    setLoading(true)
    setErrors(null)
    setProject(null)
    setScans([])

    async function getProject() {
      try {
        const [projectData, scanData] = await Promise.all([
          fetchOneProject(projectId),
          fetchProjectScans(projectId),
        ])
        if (active) {
          setProject(projectData)
          setScans(scanData)
        }
      } catch (error) {
        if (active) setErrors(error.response?.status === 404 ? 'Project not found.' : error.response?.data || 'Unable to load the project and its scans. Please try again.')
      } finally {
        if (active) setLoading(false)
      }
    }

    getProject()
    return () => {
      active = false
    }
  }, [projectId, reload])

  if (loading) return <p role="status">Loading project and scan history...</p>
  if (errors) {
    return (
      <section className="page">
        <h1>Project detail</h1>
        <ErrorList errors={errors} />
        <button className="btn" type="button" onClick={() => setReload(reload + 1)}>Try again</button>{' '}
        <Link to="/projects">Back to projects</Link>
      </section>
    )
  }

  const scanHistory = [...scans].sort((first, second) => new Date(second.created_at) - new Date(first.created_at))

  return (
    <>
      <section className="page-head">
        <div className="stack">
          <h1>{project.name}</h1>
          <p className="muted">{project.description}</p>
          <p className="muted small">Created: <time dateTime={project.created_at}>{new Date(project.created_at).toLocaleString()}</time></p>
        </div>
        <p className="actions">
          <Link className="btn" to="/projects">Back to projects</Link>{' '}
          <Link className="btn" to={`/projects/${project.id}/edit`}>Edit project</Link>{' '}
          <Link className="btn btn-p" to={`/projects/${project.id}/scans/new`}>New scan</Link>
        </p>
      </section>

      <section className="card stack" aria-labelledby="project-score-title">
        <h2 id="project-score-title">Score trend</h2>
        <ScoreTrend scans={scanHistory} />
      </section>

      <section className="stack" aria-labelledby="project-history-title">
        <h2 id="project-history-title">Scan history ({scanHistory.length})</h2>
        {scanHistory.length === 0 ? <p className="card empty">No scans yet. Start a new scan for this project.</p> : (
          <div className="table-wrap">
            <table className="t">
              <thead>
                <tr><th scope="col">Scan</th><th scope="col">Status</th><th scope="col">Level</th><th scope="col">Score</th><th scope="col">Created</th></tr>
              </thead>
              <tbody>
                {scanHistory.map((scan) => (
                  <tr key={scan.id}>
                    <td><Link to={`/scans/${scan.id}`}>Scan #{scan.id}</Link></td>
                    <td><StatusBadge status={scan.status} /></td>
                    <td>{scan.level}</td>
                    <td>{['completed', 'partial'].includes(scan.status) && scan.score != null ? `${scan.score}/100` : 'Not available'}</td>
                    <td className="muted"><time dateTime={scan.created_at}>{new Date(scan.created_at).toLocaleString()}</time></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  )
}

export default ProjectDetails
