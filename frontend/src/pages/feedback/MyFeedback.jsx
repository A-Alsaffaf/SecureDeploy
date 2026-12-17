import { useEffect, useState } from 'react'
import { Link, useLocation } from 'react-router'
import { fetchMyFeedback } from '../../services/FeedbackServices'
import ErrorList from '../../components/ErrorList'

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
    <section>
      <h1>My feedback</h1>
      <p><Link to="/feedback">Submit feedback</Link></p>
      {location.state?.submitted && <p role="status">Feedback submitted.</p>}
      {loading ? <p role="status">Loading your feedback...</p> : errors ? (
        <>
          <ErrorList errors={errors} />
          <button type="button" onClick={() => setReload(reload + 1)}>Try again</button>
        </>
      ) : feedback.length === 0 ? (
        <p>You have not submitted feedback yet.</p>
      ) : (
        <ul>
          {feedback.map((item) => (
            <li key={item.id}>
              <h2>Feedback #{item.id}: {item.type}</h2>
              <p>Status: {item.admin_status}</p>
              {item.type === 'rating' && <p>Rating: {item.stars}/5 stars</p>}
              <p>{item.message || 'No message provided.'}</p>
              <p>{item.scan ? <Link to={`/scans/${item.scan}`}>Scan #{item.scan}</Link> : 'General feedback (no scan)'}</p>
              <p>Submitted: <time dateTime={item.created_at}>{new Date(item.created_at).toLocaleString()}</time></p>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

export default MyFeedback
