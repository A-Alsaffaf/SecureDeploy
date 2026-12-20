import { useEffect, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router'
import { fetchOneProject, updateProject } from '../../services/ProjectServices'
import ErrorList from '../../components/ErrorList'
import './ProjectForm.css'

function EditProject() {
  const { projectId } = useParams()
  const navigate = useNavigate()
  const [formData, setFormData] = useState({
    name: '',
    description: '',
  })
  const [archive, setArchive] = useState(null)
  const [loading, setLoading] = useState(true)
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
    setLoading(true)

    async function getProject() {
      try {
        const project = await fetchOneProject(projectId)
        if (active) setFormData({ name: project.name, description: project.description })
      } catch (error) {
        if (active) setLoadError(error.response?.status === 404 ? 'Project not found.' : 'Unable to load the project. Please try again.')
      } finally {
        if (active) setLoading(false)
      }
    }
    getProject()
    return () => {
      active = false
    }
  }, [projectId, reload])

  function handleChange(event) {
    setErrors(null)
    setFormData({ ...formData, [event.target.name]: event.target.value })
  }

  function handleArchiveChange(event) {
    setErrors(null)
    setArchive(event.target.files[0] || null)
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
      await updateProject(projectId, payload)
      navigate('/projects', { replace: true })
    } catch (error) {
      setErrors(error.response?.data || 'Unable to save the project. Please try again.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <section className="page page-narrow">
      <div className="page-head">
        <h1>Edit project</h1>
        <p className="actions"><Link className="btn btn-s" to="/projects">Back to projects</Link></p>
      </div>
      {loading ? <p role="status">Loading project...</p> : loadError ? (
        <>
          <ErrorList errors={loadError} />
          <button className="btn" type="button" onClick={() => setReload(reload + 1)}>Try again</button>
        </>
      ) : (
        <>
          <ErrorList errors={errors} />
          <form className="card form-card" onSubmit={handleSubmit}>
            <div className="f">
              <label htmlFor="name">Name</label>
              <input
                className="in"
                type="text"
                name="name"
                id="name"
                value={formData.name}
                onChange={handleChange}
                maxLength={120}
                required
                disabled={submitting}
              />
            </div>
            <div className="f">
              <label htmlFor="description">Description</label>
              <textarea
                className="in"
                name="description"
                id="description"
                value={formData.description}
                onChange={handleChange}
                required
                disabled={submitting}
              />
            </div>
            <div className="f">
              <label htmlFor="zip_file">Replace ZIP archive (optional)</label>
              <div className="dropzone">
                <svg className="dropzone-icon" width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true"><path d="M12 16V4M7 9l5-5 5 5M4 20h16" /></svg>
                <input
                  key={`${projectId}-${reload}`}
                  type="file"
                  name="zip_file"
                  id="zip_file"
                  accept=".zip"
                  onChange={handleArchiveChange}
                  disabled={submitting}
                />
              </div>
            </div>
            <p className="muted small">Leave the archive empty to keep the existing file.</p>
            <button className="btn btn-p form-submit" type="submit" disabled={submitting}>{submitting ? 'Saving...' : 'Save changes'}</button>
          </form>
        </>
      )}
    </section>
  )
}

export default EditProject
