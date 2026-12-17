import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { submitFeedback } from '../../services/feedbackService'
import { getAllScans } from '../../services/scanService'
import ErrorList from '../../components/ErrorList'

function SubmitFeedbackPage() {
  const navigate = useNavigate()
  const [formData, setFormData] = useState({ type: 'rating', stars: '', message: '', scan: '' })
  const [scans, setScans] = useState([])
  const [loading, setLoading] = useState(true)
  const [scanErrors, setScanErrors] = useState(null)
  const [errors, setErrors] = useState(null)
  const [submitting, setSubmitting] = useState(false)
  const [reload, setReload] = useState(0)

  useEffect(() => {
    let active = true
    setLoading(true)
    setScanErrors(null)
    async function loadScans() {
      try {
        const data = await getAllScans()
        if (active) setScans(data)
      } catch (error) {
        if (active) setScanErrors('Unable to load your scans. You can still submit general feedback without a scan.')
      } finally {
        if (active) setLoading(false)
      }
    }
    loadScans()
    return () => { active = false }
  }, [reload])

  function handleChange(event) {
    setErrors(null)
    const { name, value } = event.target
    if (name === 'type') setFormData({ ...formData, type: value, stars: '' })
    else setFormData({ ...formData, [name]: value })
  }

  async function handleSubmit(event) {
    event.preventDefault()
    if (submitting) return
    setErrors(null)
    if (formData.type !== 'rating' && !formData.message.trim()) {
      setErrors({ message: ['Please write a message.'] })
      return
    }
    const payload = {
      type: formData.type,
      message: formData.message.trim(),
      scan: formData.scan ? Number(formData.scan) : null,
    }
    if (formData.type === 'rating') payload.stars = Number(formData.stars)
    setSubmitting(true)
    try {
      await submitFeedback(payload)
      navigate('/feedback/mine', { replace: true, state: { submitted: true } })
    } catch (error) {
      setErrors(error.response?.data || 'Unable to submit feedback. Please try again.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <section>
      <h1>Submit feedback</h1>
      <p><Link to="/feedback/mine">My feedback</Link></p>
      <ErrorList errors={errors} />
      <form onSubmit={handleSubmit}>
        <label>Feedback type
          <select name="type" value={formData.type} onChange={handleChange} disabled={submitting}>
            <option value="rating">Rating</option>
            <option value="issue">Issue</option>
            <option value="proposal">Proposal</option>
          </select>
        </label>
        {formData.type === 'rating' && (
          <fieldset disabled={submitting}>
            <legend>Star rating (required)</legend>
            {[1, 2, 3, 4, 5].map((stars) => (
              <label key={stars}>
                <input type="radio" name="stars" value={stars} checked={formData.stars === String(stars)} onChange={handleChange} required />
                {stars} {stars === 1 ? 'star' : 'stars'}
              </label>
            ))}
          </fieldset>
        )}
        <label>Message {formData.type === 'rating' ? '(optional)' : '(required)'}
          <textarea name="message" value={formData.message} onChange={handleChange} required={formData.type !== 'rating'} disabled={submitting} />
        </label>
        <ErrorList errors={scanErrors} />
        {scanErrors && <button type="button" disabled={loading || submitting} onClick={() => setReload(reload + 1)}>Reload scans</button>}
        {loading && <p role="status">Loading your scans...</p>}
        <label>Related scan (optional)
          <select name="scan" value={formData.scan} onChange={handleChange} disabled={loading || submitting || Boolean(scanErrors)}>
            <option value="">General feedback (no scan)</option>
            {scans.map((scan) => <option key={scan.id} value={scan.id}>Scan #{scan.id} - {scan.project_name} ({scan.status})</option>)}
          </select>
        </label>
        <button type="submit" disabled={submitting}>{submitting ? 'Submitting...' : 'Submit feedback'}</button>
      </form>
    </section>
  )
}

export default SubmitFeedbackPage
