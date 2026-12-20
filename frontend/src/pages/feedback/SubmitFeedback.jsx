import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { submitFeedback } from '../../services/FeedbackServices'
import { fetchAllScans } from '../../services/ScanServices'
import ErrorList from '../../components/ErrorList'
import './SubmitFeedback.css'

function SubmitFeedback() {
  const navigate = useNavigate()
  const [formData, setFormData] = useState({
    type: 'rating',
    stars: '',
    message: '',
    scan: '',
  })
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
    async function getAllScans() {
      try {
        const data = await fetchAllScans()
        if (active) setScans(data)
      } catch (error) {
        if (active) setScanErrors('Unable to load your scans. You can still submit general feedback without a scan.')
      } finally {
        if (active) setLoading(false)
      }
    }
    getAllScans()
    return () => {
      active = false
    }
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
    <section className="page page-narrow">
      <div className="page-head">
        <h1>Submit feedback</h1>
        <p className="actions"><Link className="btn btn-s" to="/feedback/mine">My feedback</Link></p>
      </div>
      <ErrorList errors={errors} />
      <form className="card form-card" onSubmit={handleSubmit}>
        <div className="f">
          <label htmlFor="type">Feedback type</label>
          <select
            className="in"
            id="type"
            name="type"
            value={formData.type}
            onChange={handleChange}
            disabled={submitting}
          >
            <option value="rating">Rating</option>
            <option value="issue">Issue</option>
            <option value="proposal">Proposal</option>
          </select>
        </div>
        {formData.type === 'rating' && (
          <fieldset className="stars" disabled={submitting}>
            <legend>Star rating (required)</legend>
            {[1, 2, 3, 4, 5].map((stars) => (
              <div key={stars} className="star">
                <label className="btn star-label" htmlFor={`stars-${stars}`}>
                  <span aria-hidden="true">★</span>
                  <span className="sr-only">{stars} {stars === 1 ? 'star' : 'stars'}</span>
                </label>
                <input
                  className="sr-only"
                  id={`stars-${stars}`}
                  type="radio"
                  name="stars"
                  value={stars}
                  checked={formData.stars === String(stars)}
                  onChange={handleChange}
                  required
                />
              </div>
            ))}
          </fieldset>
        )}
        <div className="f">
          <label htmlFor="message">Message {formData.type === 'rating' ? '(optional)' : '(required)'}</label>
          <textarea
            className="in"
            id="message"
            name="message"
            value={formData.message}
            onChange={handleChange}
            required={formData.type !== 'rating'}
            disabled={submitting}
          />
        </div>
        <ErrorList errors={scanErrors} />
        {scanErrors && <button className="btn btn-s self-start" type="button" disabled={loading || submitting} onClick={() => setReload(reload + 1)}>Reload scans</button>}
        {loading && <p role="status">Loading your scans...</p>}
        <div className="f">
          <label htmlFor="scan">Related scan (optional)</label>
          <select
            className="in"
            id="scan"
            name="scan"
            value={formData.scan}
            onChange={handleChange}
            disabled={loading || submitting || Boolean(scanErrors)}
          >
            <option value="">General feedback (no scan)</option>
            {scans.map((scan) => <option key={scan.id} value={scan.id}>Scan #{scan.id} - {scan.project_name} ({scan.status})</option>)}
          </select>
        </div>
        <button className="btn btn-p form-submit" type="submit" disabled={submitting}>{submitting ? 'Submitting...' : 'Submit feedback'}</button>
      </form>
    </section>
  )
}

export default SubmitFeedback
