import { useEffect, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { getProjectById, createProject, updateProjectById } from '../../services/projectService'
import ErrorList from '../../components/ErrorList'

function ProjectFormPage() {
  const { id } = useParams()
  const navigate = useNavigate()
  const [formData, setFormData] = useState({ name: '', description: '' })
  const [archive, setArchive] = useState(null)
  const [loading, setLoading] = useState(Boolean(id))
  const [loadError, setLoadError] = useState(null)
  const [errors, setErrors] = useState(null)
  const [submitting, setSubmitting] = useState(false)
  const [reload, setReload] = useState(0)

  useEffect(() => {
    let active = true
    setArchive(null)
    setErrors(null)
    setLoadError(null)
    setFormData({ name: '', description: '' })
    setLoading(Boolean(id))
    if (!id) return () => { active = false }

    async function loadProject() {
      try {
        const project = await getProjectById(id)
        if (active) setFormData({ name: project.name, description: project.description })
      } catch (error) {
        if (active) setLoadError(error.response?.status === 404 ? 'Project not found.' : 'Unable to load the project. Please try again.')
      } finally {
        if (active) setLoading(false)
      }
    }
    loadProject()
    return () => { active = false }
  }, [id, reload])

  function handleChange(event) {
    setErrors(null)
    setFormData({ ...formData, [event.target.name]: event.target.value })
  }

  async function handleSubmit(event) {
    event.preventDefault()
    if (submitting) return
    setErrors(null)
    const payload = new FormData()
    payload.append('name', formData.name)
    payload.append('description', formData.description)
    if (archive) payload.append('zip_file', archive)
    setSubmitting(true)
    try {
      if (id) await updateProjectById(id, payload)
      else await createProject(payload)
      navigate('/projects', { replace: true })
    } catch (error) {
      setErrors(error.response?.data || 'Unable to save the project. Please try again.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <section>
      <h1>{id ? 'Edit project' : 'Create project'}</h1>
      <p><Link to="/projects">Back to projects</Link></p>
      {loading ? <p role="status">Loading project...</p> : loadError ? (
        <>
          <ErrorList errors={loadError} />
          <button type="button" onClick={() => setReload(reload + 1)}>Try again</button>
        </>
      ) : (
        <>
          <ErrorList errors={errors} />
          <form onSubmit={handleSubmit}>
            <label>Name
              <input name="name" value={formData.name} onChange={handleChange} maxLength={120} required disabled={submitting} />
            </label>
            <label>Description
              <textarea name="description" value={formData.description} onChange={handleChange} required disabled={submitting} />
            </label>
            <label>{id ? 'Replace ZIP archive (optional)' : 'ZIP archive'}
              <input key={`${id || 'new'}-${reload}`} name="zip_file" type="file" accept=".zip" required={!id} disabled={submitting}
                onChange={(event) => { setErrors(null); setArchive(event.target.files[0] || null) }} />
            </label>
            {id && <p>Leave the archive empty to keep the existing file.</p>}
            <button type="submit" disabled={submitting}>{submitting ? 'Saving...' : id ? 'Save changes' : 'Create project'}</button>
          </form>
        </>
      )}
    </section>
  )
}

export default ProjectFormPage
