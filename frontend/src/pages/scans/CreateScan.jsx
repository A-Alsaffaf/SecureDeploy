import { useEffect, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router'
import { fetchOneProject } from '../../services/ProjectServices'
import { createScan, fetchScanLevels, toolName } from '../../services/ScanServices'
import ErrorList from '../../components/ErrorList'
import './CreateScan.css'

const LEVELS = [
  { value: 'basic', label: 'Basic' },
  { value: 'advanced', label: 'Advanced' },
]

function CreateScan() {
  const { projectId } = useParams()
  const navigate = useNavigate()
  const [project, setProject] = useState(null)
  const [levels, setLevels] = useState({})
  const [level, setLevel] = useState('basic')
  const [loading, setLoading] = useState(true)
  const [errors, setErrors] = useState(null)
  const [sendErrors, setSendErrors] = useState(null)
  const [sending, setSending] = useState(false)
  const [reload, setReload] = useState(0)

  useEffect(() => {
    let active = true
    setLoading(true)
    setErrors(null)

    async function getData() {
      try {
        const [projectData, levelData] = await Promise.all([fetchOneProject(projectId), fetchScanLevels()])
        if (active) {
          setProject(projectData)
          setLevels(levelData)
          setLevel(LEVELS.find(({ value }) => levelData[value]?.length)?.value || 'basic')
        }
      } catch (error) {
        if (active) setErrors(error.response?.status === 404 ? 'Project not found.' : 'Unable to load the project and scan levels. Please try again.')
      } finally {
        if (active) setLoading(false)
      }
    }

    getData()
    return () => {
      active = false
    }
  }, [projectId, reload])

  async function handleSubmit(event) {
    event.preventDefault()
    setSending(true)
    setSendErrors(null)
    try {
      const scan = await createScan(project.id, level)
      navigate(`/scans/${scan.id}`)
    } catch (error) {
      setSendErrors(error.response?.data || 'Could not start the scan. Please try again.')
      setSending(false)
    }
  }

  if (loading) return <p role="status">Loading project and scan levels...</p>
  if (errors) {
    return (
      <section className="page">
        <h1>New scan</h1>
        <ErrorList errors={errors} />
        <button className="btn" type="button" onClick={() => setReload(reload + 1)}>Try again</button>{' '}
        <Link to={`/projects/${projectId}`}>Back to project</Link>
      </section>
    )
  }

  const selectedTools = levels[level] || []

  return (
    <section className="page page-mid">
      <h1>New scan: {project.name}</h1>
      <form onSubmit={handleSubmit}>
        <fieldset className="levels" disabled={sending}>
          <legend>Scan level</legend>
          {LEVELS.map(({ value, label }) => {
            const tools = levels[value] || []
            return (
              <div key={value} className="card level-card">
                <input
                  id={`level-${value}`}
                  type="radio"
                  name="level"
                  value={value}
                  checked={level === value}
                  disabled={tools.length === 0}
                  onChange={(event) => setLevel(event.target.value)}
                />
                <label htmlFor={`level-${value}`}>
                  <span>
                    <strong>{label}</strong>:{' '}
                    {tools.length ? tools.map(toolName).join(', ') : 'No tools are enabled for this level.'}
                  </span>
                </label>
              </div>
            )
          })}
        </fieldset>
        <ErrorList errors={sendErrors} />
        <div className="form-actions">
          <button className="btn btn-p" type="submit" disabled={sending || selectedTools.length === 0}>
            {sending ? 'Starting...' : 'Start scan'}
          </button>
        </div>
      </form>
      <p><Link className="btn btn-s" to={`/projects/${project.id}`}>Back to project</Link></p>
    </section>
  )
}

export default CreateScan
