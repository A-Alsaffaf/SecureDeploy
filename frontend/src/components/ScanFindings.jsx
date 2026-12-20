import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import { fetchScanFindings } from '../services/FindingServices'
import { toolName } from '../services/ScanServices'
import ErrorList from './ErrorList'
import SeverityBadge from './common/SeverityBadge'
import './ScanFindings.css'

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
const STATUS_LABELS = {
  open: 'Open',
  fixed: 'Fixed',
  false_positive: 'False positive',
  accepted_risk: 'Accepted risk',
}

function ScanFindings({ scanId }) {
  const [findings, setFindings] = useState([])
  const [filters, setFilters] = useState({ severity: '', status: '' })
  const [loading, setLoading] = useState(true)
  const [errors, setErrors] = useState(null)
  const [reload, setReload] = useState(0)

  useEffect(() => {
    let active = true
    setLoading(true)
    setErrors(null)

    async function getFindings() {
      try {
        const data = await fetchScanFindings(scanId, filters)
        if (active) setFindings(data)
      } catch (error) {
        if (active) setErrors(error.response?.data || 'Unable to load the findings. Please try again.')
      } finally {
        if (active) setLoading(false)
      }
    }

    getFindings()
    return () => {
      active = false
    }
  }, [scanId, filters, reload])

  function handleChange(event) {
    setFilters({ ...filters, [event.target.name]: event.target.value })
  }

  const filtered = filters.severity || filters.status

  return (
    <>
      <form className="findings-filters">
        <div className="f">
          <label htmlFor="findings-severity">Severity</label>
          <select className="in" id="findings-severity" name="severity" value={filters.severity} onChange={handleChange}>
            <option value="">All</option>
            {SEVERITIES.map((severity) => <option key={severity} value={severity}>{severity}</option>)}
          </select>
        </div>
        <div className="f">
          <label htmlFor="findings-status">Status</label>
          <select className="in" id="findings-status" name="status" value={filters.status} onChange={handleChange}>
            <option value="">All</option>
            {Object.entries(STATUS_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </div>
      </form>

      {loading ? <p role="status">Loading findings...</p> : errors ? (
        <>
          <ErrorList errors={errors} />
          <button className="btn" type="button" onClick={() => setReload(reload + 1)}>Try again</button>
        </>
      ) : findings.length === 0 ? (
        <p className="card empty">{filtered ? 'No findings match these filters.' : 'No findings in this scan.'}</p>
      ) : (
        <div className="table-wrap">
          <table className="t">
            <thead>
              <tr><th scope="col">Severity</th><th scope="col">Tool</th><th scope="col">Title</th><th scope="col">File</th><th scope="col">Line</th><th scope="col">Status</th></tr>
            </thead>
            <tbody>
              {findings.map((finding) => (
                <tr key={finding.id}>
                  <td><SeverityBadge severity={finding.severity} /></td>
                  <td>{toolName(finding.tool)}</td>
                  <td><Link to={`/findings/${finding.id}`}>{finding.title}</Link></td>
                  <td className="mono muted">{finding.file}</td>
                  <td className="mono">{finding.line ?? ''}</td>
                  <td>{STATUS_LABELS[finding.status] || finding.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}

export default ScanFindings
