import { useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { createNewProject } from '../../services/ProjectServices'
import ErrorList from '../../components/ErrorList'
import './ProjectForm.css'

function CreateProject() {
  const [formData, setFormData] = useState({
    name: '',
    description: '',
  })
  const [archive, setArchive] = useState(null)
  const [errors, setErrors] = useState(null)
  const [submitting, setSubmitting] = useState(false)
  const navigate = useNavigate()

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
    setSubmitting(true)

    const payload = new FormData()
    payload.append('name', formData.name)
    payload.append('description', formData.description)
    if (archive) payload.append('zip_file', archive)

    try {
      await createNewProject(payload)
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
        <h1>Create project</h1>
        <p className="actions"><Link className="btn btn-s" to="/projects">Back to projects</Link></p>
      </div>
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
          <label htmlFor="zip_file">ZIP archive</label>
          <div className="dropzone">
            <svg className="dropzone-icon" width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true"><path d="M12 16V4M7 9l5-5 5 5M4 20h16" /></svg>
            <input
              type="file"
              name="zip_file"
              id="zip_file"
              accept=".zip"
              onChange={handleArchiveChange}
              required
              disabled={submitting}
            />
          </div>
        </div>
        <button className="btn btn-p form-submit" type="submit" disabled={submitting}>{submitting ? 'Saving...' : 'Create project'}</button>
      </form>
    </section>
  )
}

export default CreateProject
