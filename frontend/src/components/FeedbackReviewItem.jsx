import { useState } from 'react'
import { updateFeedbackStatus } from '../services/FeedbackServices'
import ErrorList from './ErrorList'
import './FeedbackReviewItem.css'

const STATUS_CLASSES = {
  new: 'sev-low',
  reviewed: 'sev-info',
  resolved: 'st-ok',
}

function FeedbackReviewItem({ feedback }) {
  const [formData, setFormData] = useState({ admin_status: feedback.admin_status })
  const [savedStatus, setSavedStatus] = useState(feedback.admin_status)
  const [submitting, setSubmitting] = useState(false)
  const [errors, setErrors] = useState(null)
  const [message, setMessage] = useState('')

  function handleChange(event) {
    setErrors(null)
    setMessage('')
    setFormData({ ...formData, [event.target.name]: event.target.value })
  }

  async function handleSubmit(event) {
    event.preventDefault()
    if (submitting) return
    setSubmitting(true)
    setErrors(null)
    setMessage('')
    try {
      const data = await updateFeedbackStatus(feedback.id, formData)
      setSavedStatus(data.admin_status)
      setFormData({ admin_status: data.admin_status })
      setMessage('Feedback status saved.')
    } catch (error) {
      setErrors(error.response?.status === 404 ? 'Feedback not found.' : error.response?.data || 'Unable to update feedback. Please try again.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <li className="card review-item">
      <div className="item-main">
        <h2>Feedback #{feedback.id}: {feedback.type}</h2>
        <p className="muted small">Submitted by user #{feedback.user}</p>
        <p className="muted small">Current status: <span className={`badge ${STATUS_CLASSES[savedStatus] || 'sev-info'}`}>{savedStatus}</span></p>
        {feedback.type === 'rating' && <p className="rating">Rating: {feedback.stars}/5 stars</p>}
        <p>{feedback.message || 'No message provided.'}</p>
        <p className="muted small">{feedback.scan ? `Related scan: #${feedback.scan}` : 'General feedback (no scan)'}</p>
        <p className="muted small">Submitted: <time dateTime={feedback.created_at}>{new Date(feedback.created_at).toLocaleString()}</time></p>
      </div>
      <div className="review-side">
        <ErrorList errors={errors} />
        {message && <p className="success" role="status">{message}</p>}
        <form onSubmit={handleSubmit}>
          <div className="f">
            <label htmlFor={`feedback-status-${feedback.id}`}>Review status</label>
            <select className="in" id={`feedback-status-${feedback.id}`} name="admin_status" value={formData.admin_status} onChange={handleChange} disabled={submitting}>
              <option value="new">New</option>
              <option value="reviewed">Reviewed</option>
              <option value="resolved">Resolved</option>
            </select>
          </div>
          <button className="btn btn-p btn-s" type="submit" disabled={submitting || formData.admin_status === savedStatus}>{submitting ? 'Saving...' : 'Save status'}</button>
        </form>
      </div>
    </li>
  )
}

export default FeedbackReviewItem
