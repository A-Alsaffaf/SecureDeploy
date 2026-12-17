import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router'
import { fetchOneProject } from '../../services/ProjectServices'
import { fetchProjectScans } from '../../services/ScanServices'
import ErrorList from '../../components/ErrorList'
import ScoreTrend from '../../components/ScoreTrend'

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
      <section>
        <h1>Project detail</h1>
        <ErrorList errors={errors} />
        <button type="button" onClick={() => setReload(reload + 1)}>Try again</button>{' '}
        <Link to="/projects">Back to projects</Link>
      </section>
    )
  }

  const scanHistory = [...scans].sort((first, second) => new Date(second.created_at) - new Date(first.created_at))

  return (
    <>
      <section>
        <h1>{project.name}</h1>
        <p>{project.description}</p>
        <p>Created: <time dateTime={project.created_at}>{new Date(project.created_at).toLocaleString()}</time></p>
        <p>
          <Link to="/projects">Back to projects</Link>{' '}
          <Link to={`/projects/${project.id}/edit`}>Edit project</Link>{' '}
          <Link to={`/projects/${project.id}/scans/new`}>New scan</Link>
        </p>
      </section>

      <section aria-labelledby="project-score-title">
        <h2 id="project-score-title">Score trend</h2>
        <ScoreTrend scans={scanHistory} />
      </section>

      <section aria-labelledby="project-history-title">
        <h2 id="project-history-title">Scan history ({scanHistory.length})</h2>
        {scanHistory.length === 0 ? <p>No scans yet. Start a new scan for this project.</p> : (
          <table>
            <thead>
              <tr><th scope="col">Scan</th><th scope="col">Status</th><th scope="col">Level</th><th scope="col">Score</th><th scope="col">Created</th></tr>
            </thead>
            <tbody>
              {scanHistory.map((scan) => (
                <tr key={scan.id}>
                  <td><Link to={`/scans/${scan.id}`}>Scan #{scan.id}</Link></td>
                  <td>{scan.status}</td>
                  <td>{scan.level}</td>
                  <td>{['completed', 'partial'].includes(scan.status) && scan.score != null ? `${scan.score}/100` : 'Not available'}</td>
                  <td><time dateTime={scan.created_at}>{new Date(scan.created_at).toLocaleString()}</time></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  )
}

export default ProjectDetails
