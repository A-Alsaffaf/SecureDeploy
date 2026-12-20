import { useEffect, useState } from 'react'
import { Link, useLocation } from 'react-router'
import { fetchMyFeedback } from '../../services/FeedbackServices'
import ErrorList from '../../components/ErrorList'

const STATUS_CLASSES = {
  new: 'sev-low',
  reviewed: 'sev-info',
  resolved: 'st-ok',
}

function MyFeedback() {
  const location = useLocation()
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
        const data = await fetchMyFeedback()
        if (active) setFeedback(data)
      } catch (error) {
        if (active) setErrors(error.response?.data || 'Unable to load your feedback. Please try again.')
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
    <section className="page page-mid">
      <div className="page-head">
        <h1>My feedback</h1>
        <p className="actions"><Link className="btn btn-p" to="/feedback">Submit feedback</Link></p>
      </div>
      {location.state?.submitted && <p className="card success-box" role="status">Feedback submitted.</p>}
      {loading ? <p role="status">Loading your feedback...</p> : errors ? (
        <>
          <ErrorList errors={errors} />
          <button className="btn" type="button" onClick={() => setReload(reload + 1)}>Try again</button>
        </>
      ) : feedback.length === 0 ? (
        <p className="card empty">You have not submitted feedback yet.</p>
      ) : (
        <ul className="list-plain stack">
          {feedback.map((item) => (
            <li key={item.id} className="card stack">
              <h2>Feedback #{item.id}: {item.type}</h2>
              <p className="muted">Status: <span className={`badge ${STATUS_CLASSES[item.admin_status] || 'sev-info'}`}>{item.admin_status}</span></p>
              {item.type === 'rating' && <p className="rating">Rating: {item.stars}/5 stars</p>}
              <p>{item.message || 'No message provided.'}</p>
              <div className="meta small">
                <p>{item.scan ? <Link to={`/scans/${item.scan}`}>Scan #{item.scan}</Link> : 'General feedback (no scan)'}</p>
                <p>Submitted: <time dateTime={item.created_at}>{new Date(item.created_at).toLocaleString()}</time></p>
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

export default MyFeedback
