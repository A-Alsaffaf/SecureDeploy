import { useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { createNewProject } from '../../services/ProjectServices'
import ErrorList from '../../components/ErrorList'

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
    <section>
      <h1>Create project</h1>
      <p><Link to="/projects">Back to projects</Link></p>
      <ErrorList errors={errors} />
      <form onSubmit={handleSubmit}>
        <div>
          <label htmlFor="name">Name</label>
          <input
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
        <div>
          <label htmlFor="description">Description</label>
          <textarea
            name="description"
            id="description"
            value={formData.description}
            onChange={handleChange}
            required
            disabled={submitting}
          />
        </div>
        <div>
          <label htmlFor="zip_file">ZIP archive</label>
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
        <button type="submit" disabled={submitting}>{submitting ? 'Saving...' : 'Create project'}</button>
      </form>
    </section>
  )
}

export default CreateProject
