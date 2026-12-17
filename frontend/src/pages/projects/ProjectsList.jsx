import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import { fetchAllProjects, deleteProject } from '../../services/ProjectServices'
import ErrorList from '../../components/ErrorList'

function ProjectsList() {
  const [projects, setProjects] = useState([])
  const [loading, setLoading] = useState(true)
  const [errors, setErrors] = useState(null)
  const [reload, setReload] = useState(0)
  const [deletingId, setDeletingId] = useState(null)

  useEffect(() => {
    let active = true
    setLoading(true)
    setErrors(null)
    async function getAllProjects() {
      try {
        const data = await fetchAllProjects()
        if (active) setProjects(data)
      } catch (error) {
        if (active) setErrors(error.response?.data || 'Unable to load your projects. Please try again.')
      } finally {
        if (active) setLoading(false)
      }
    }
    getAllProjects()
    return () => {
      active = false
    }
  }, [reload])

  async function handleDelete(project) {
    if (deletingId !== null) return
    if (!window.confirm(`Delete "${project.name}" and its scans, findings, and reports? This cannot be undone.`)) return
    setDeletingId(project.id)
    setErrors(null)
    try {
      await deleteProject(project.id)
      setProjects((currentProjects) => currentProjects.filter((item) => item.id !== project.id))
    } catch (error) {
      setErrors(error.response?.data || 'Unable to delete the project. Please try again.')
    } finally {
      setDeletingId(null)
    }
  }

  return (
    <section>
      <h1>Your projects</h1>
      <p><Link to="/projects/new">Create project</Link></p>
      <ErrorList errors={errors} />
      {errors && <button type="button" disabled={loading || deletingId !== null} onClick={() => setReload(reload + 1)}>Reload projects</button>}
      {loading ? <p role="status">Loading projects...</p> : projects.length === 0 ? (
        <p>You have no projects yet. Create a project to get started.</p>
      ) : (
        <ul>
          {projects.map((project) => (
            <li key={project.id}>
              <Link to={`/projects/${project.id}`}>{project.name}</Link>
              {project.description && <p>{project.description}</p>}
              <p>Created: <time dateTime={project.created_at}>{new Date(project.created_at).toLocaleString()}</time></p>
              <Link to={`/projects/${project.id}/edit`}>Edit</Link>{' '}
              <button type="button" disabled={deletingId !== null} onClick={() => handleDelete(project)}>
                {deletingId === project.id ? 'Deleting...' : 'Delete'}
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

export default ProjectsList
