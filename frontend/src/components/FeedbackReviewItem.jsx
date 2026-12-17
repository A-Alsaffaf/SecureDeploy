import { useState } from 'react'
import { updateFeedbackStatus } from '../services/FeedbackServices'
import ErrorList from './ErrorList'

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
    <li>
      <h2>Feedback #{feedback.id}: {feedback.type}</h2>
      <p>Submitted by user #{feedback.user}</p>
      <p>Current status: {savedStatus}</p>
      {feedback.type === 'rating' && <p>Rating: {feedback.stars}/5 stars</p>}
      <p>{feedback.message || 'No message provided.'}</p>
      <p>{feedback.scan ? `Related scan: #${feedback.scan}` : 'General feedback (no scan)'}</p>
      <p>Submitted: <time dateTime={feedback.created_at}>{new Date(feedback.created_at).toLocaleString()}</time></p>
      <ErrorList errors={errors} />
      {message && <p role="status">{message}</p>}
      <form onSubmit={handleSubmit}>
        <div>
          <label htmlFor={`feedback-status-${feedback.id}`}>Review status</label>
          <select id={`feedback-status-${feedback.id}`} name="admin_status" value={formData.admin_status} onChange={handleChange} disabled={submitting}>
            <option value="new">New</option>
            <option value="reviewed">Reviewed</option>
            <option value="resolved">Resolved</option>
          </select>
        </div>
        <button type="submit" disabled={submitting || formData.admin_status === savedStatus}>{submitting ? 'Saving...' : 'Save status'}</button>
      </form>
    </li>
  )
}

export default FeedbackReviewItem
