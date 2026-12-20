import { useEffect, useState } from 'react'
import { fetchAllFeedback } from '../../services/FeedbackServices'
import FeedbackReviewItem from '../../components/FeedbackReviewItem'
import ErrorList from '../../components/ErrorList'

const STATUS_CHIPS = [
  { value: 'new', className: 'sev-low' },
  { value: 'reviewed', className: 'sev-info' },
  { value: 'resolved', className: 'st-ok' },
]

function FeedbackReview() {
  const [feedback, setFeedback] = useState([])
  const [loading, setLoading] = useState(true)
  const [errors, setErrors] = useState(null)
  const [reload, setReload] = useState(0)

  useEffect(() => {
    let active = true
    setLoading(true)
    setErrors(null)
    async function getFeedback() {
      try {
        const data = await fetchAllFeedback()
        if (active) setFeedback(data)
      } catch (error) {
        if (active) setErrors(error.response?.data || 'Unable to load feedback. Please try again.')
      } finally {
        if (active) setLoading(false)
      }
    }
    getFeedback()
    return () => {
      active = false
    }
  }, [reload])

  return (
    <section className="page">
      <div className="page-head">
        <h1>Feedback review</h1>
        {!loading && !errors && feedback.length > 0 && (
          <p className="actions">
            <span className="badge sev-info">All {feedback.length}</span>
            {STATUS_CHIPS.map(({ value, className }) => (
              <span key={value} className={`badge ${className}`}>
                {value} {feedback.filter((item) => item.admin_status === value).length}
              </span>
            ))}
          </p>
        )}
      </div>
      {loading ? <p role="status">Loading feedback...</p> : errors ? (
        <>
          <ErrorList errors={errors} />
          <button className="btn" type="button" onClick={() => setReload(reload + 1)}>Try again</button>
        </>
      ) : feedback.length === 0 ? (
        <p className="card empty">No feedback has been submitted yet.</p>
      ) : (
        <ul className="list-plain stack">{feedback.map((item) => <FeedbackReviewItem key={item.id} feedback={item} />)}</ul>
      )}
    </section>
  )
}

export default FeedbackReview
