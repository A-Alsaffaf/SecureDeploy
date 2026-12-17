import { useEffect, useState } from 'react'
import { fetchAllFeedback } from '../../services/FeedbackServices'
import FeedbackReviewItem from '../../components/FeedbackReviewItem'
import ErrorList from '../../components/ErrorList'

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
    <section>
      <h1>Feedback review</h1>
      {loading ? <p role="status">Loading feedback...</p> : errors ? (
        <>
          <ErrorList errors={errors} />
          <button type="button" onClick={() => setReload(reload + 1)}>Try again</button>
        </>
      ) : feedback.length === 0 ? (
        <p>No feedback has been submitted yet.</p>
      ) : (
        <ul>{feedback.map((item) => <FeedbackReviewItem key={item.id} feedback={item} />)}</ul>
      )}
    </section>
  )
}

export default FeedbackReview
