import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router'
import { fetchOneFinding, updateFindingStatus, explainFinding } from '../../services/FindingServices'
import ErrorList from '../../components/ErrorList'

function FindingDetails() {
  const { findingId } = useParams()
  const [finding, setFinding] = useState(null)
  const [formData, setFormData] = useState({ status: 'open' })
  const [loading, setLoading] = useState(true)
  const [errors, setErrors] = useState(null)
  const [statusErrors, setStatusErrors] = useState(null)
  const [explanationErrors, setExplanationErrors] = useState(null)
  const [submitting, setSubmitting] = useState(false)
  const [explaining, setExplaining] = useState(false)
  const [message, setMessage] = useState('')
  const [reload, setReload] = useState(0)

  useEffect(() => {
    let active = true
    setLoading(true)
    setFinding(null)
    setErrors(null)
    setStatusErrors(null)
    setExplanationErrors(null)
    setMessage('')

    async function getFinding() {
      try {
        const data = await fetchOneFinding(findingId)
        if (active) {
          setFinding(data)
          setFormData({ status: data.status })
        }
      } catch (error) {
        if (active) setErrors(error.response?.status === 404 ? 'Finding not found.' : error.response?.data || 'Unable to load the finding. Please try again.')
      } finally {
        if (active) setLoading(false)
      }
    }

    getFinding()
    return () => {
      active = false
    }
  }, [findingId, reload])

  function handleChange(event) {
    setStatusErrors(null)
    setMessage('')
    setFormData({ ...formData, [event.target.name]: event.target.value })
  }

  async function handleSubmit(event) {
    event.preventDefault()
    if (submitting) return
    setSubmitting(true)
    setStatusErrors(null)
    setMessage('')
    try {
      const data = await updateFindingStatus(findingId, formData.status)
      setFinding((currentFinding) => ({ ...currentFinding, status: data.status }))
      setMessage('Finding status saved.')
    } catch (error) {
      setStatusErrors(error.response?.status === 404 ? 'Finding not found.' : error.response?.data || 'Unable to save the status. Please try again.')
    } finally {
      setSubmitting(false)
    }
  }

  async function handleExplain() {
    if (explaining) return
    setExplaining(true)
    setExplanationErrors(null)
    try {
      const data = await explainFinding(findingId)
      setFinding((currentFinding) => ({ ...currentFinding, ai_explanation: data.answer }))
    } catch (error) {
      setExplanationErrors(error.response?.status === 404 ? 'Finding not found.' : error.response?.data || 'Unable to explain this finding. Please try again.')
    } finally {
      setExplaining(false)
    }
  }

  if (loading) return <p role="status">Loading finding...</p>
  if (errors) {
    return (
      <section>
        <h1>Finding detail</h1>
        <ErrorList errors={errors} />
        <button type="button" onClick={() => setReload(reload + 1)}>Try again</button>{' '}
        <Link to="/projects">Back to projects</Link>
      </section>
    )
  }

  return (
    <>
      <section>
        <h1>{finding.title}</h1>
        <p><Link to={`/scans/${finding.scan}`}>Back to scan #{finding.scan}</Link></p>
        <dl>
          <dt>Severity</dt><dd>{finding.severity}</dd>
          <dt>Status</dt><dd>{finding.status}</dd>
          <dt>Tool</dt><dd>{finding.tool}</dd>
          <dt>Rule</dt><dd>{finding.rule_id || 'Not available'}</dd>
          <dt>CWE</dt><dd>{finding.cwes?.length ? finding.cwes.join(', ') : finding.cwe || 'Not available'}</dd>
          <dt>OWASP category</dt><dd>{finding.owasp_category || 'Not available'}</dd>
          <dt>CVE</dt><dd>{finding.cve || 'Not available'}</dd>
          <dt>File</dt><dd>{finding.file || 'Not available'}</dd>
          <dt>Line</dt><dd>{finding.line ?? 'Not available'}</dd>
        </dl>
        <h2>Description</h2>
        <p>{finding.description || 'No description is available.'}</p>
      </section>

      <section aria-labelledby="finding-status-title">
        <h2 id="finding-status-title">Update status</h2>
        <ErrorList errors={statusErrors} />
        {message && <p role="status">{message}</p>}
        <form onSubmit={handleSubmit}>
          <div>
            <label htmlFor="status">Status</label>
            <select
              id="status"
              name="status"
              value={formData.status}
              onChange={handleChange}
              disabled={submitting}
            >
              <option value="open">Open</option>
              <option value="fixed">Fixed</option>
              <option value="false_positive">False positive</option>
              <option value="accepted_risk">Accepted risk</option>
            </select>
          </div>
          <button type="submit" disabled={submitting || formData.status === finding.status}>{submitting ? 'Saving...' : 'Save status'}</button>
        </form>
      </section>

      <section aria-labelledby="finding-explanation-title">
        <h2 id="finding-explanation-title">AI explanation</h2>
        <ErrorList errors={explanationErrors} />
        {finding.ai_explanation ? (
          finding.ai_explanation.split(/\n\s*\n/).map((paragraph, index) => <p key={index}>{paragraph}</p>)
        ) : (
          <p>No explanation yet. Request one for guidance on this finding and its remediation.</p>
        )}
        {!finding.ai_explanation && <button type="button" onClick={handleExplain} disabled={explaining}>{explaining ? 'Explaining...' : 'Explain this finding'}</button>}
        {explaining && <p role="status">Requesting an explanation...</p>}
      </section>
    </>
  )
}

export default FindingDetails
