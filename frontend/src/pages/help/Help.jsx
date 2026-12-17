import { useState } from 'react'
import { askQuestion } from '../../services/HelpServices'
import ErrorList from '../../components/ErrorList'

function Help() {
  const [formData, setFormData] = useState({ question: '' })
  const [messages, setMessages] = useState([])
  const [submitting, setSubmitting] = useState(false)
  const [errors, setErrors] = useState(null)

  function handleChange(event) {
    setErrors(null)
    setFormData({ ...formData, [event.target.name]: event.target.value })
  }

  async function handleSubmit(event) {
    event.preventDefault()
    if (submitting) return
    const question = formData.question.trim()
    if (!question || question.length > 1000) {
      setErrors({ question: ['Please enter a question of 1 to 1,000 characters.'] })
      return
    }
    setSubmitting(true)
    setErrors(null)
    const messageIndex = messages.length
    const history = messages
      .filter((message) => !message.pending && !message.failed && message.answer)
      .slice(-4)
      .map((message) => ({ question: message.question, answer: message.answer.slice(0, 4000) }))
    setMessages((currentMessages) => [...currentMessages, { question, answer: '', pending: true }])
    setFormData({ question: '' })
    try {
      const data = await askQuestion({ question, history })
      setMessages((currentMessages) => currentMessages.map((message, index) =>
        index === messageIndex ? { ...message, answer: data.answer, pending: false } : message
      ))
    } catch (error) {
      setMessages((currentMessages) => currentMessages.map((message, index) =>
        index === messageIndex ? { ...message, pending: false, failed: true } : message
      ))
      setFormData({ question })
      if (error.response?.status === 429) {
        setErrors(error.response.data || 'Too many questions. Please wait before trying again.')
      } else if (error.response?.status === 503) {
        setErrors('The assistant is temporarily unavailable. Please try again later.')
      } else {
        setErrors(error.response?.data || 'Unable to send your question. Please try again.')
      }
    } finally {
      setSubmitting(false)
    }
  }

  function handleClear() {
    if (submitting) return
    setMessages([])
    setFormData({ question: '' })
    setErrors(null)
  }

  return (
    <section>
      <h1>Help chatbot</h1>
      <p>Ask about SecureDeploy projects, scans, findings, reports, or feedback.</p>
      <p>The assistant cannot access your account or private scan results. For a finding explanation, use its finding detail page.</p>
      <p>The assistant can follow your recent conversation. This chat clears when you leave the page.</p>

      <section aria-labelledby="help-conversation-title" aria-live="polite">
        <h2 id="help-conversation-title">Conversation</h2>
        {messages.length === 0 ? <p>No questions yet. Ask a question below to get started.</p> : (
          <ol>
            {messages.map((message, index) => (
              <li key={index}>
                <p><strong>You:</strong> {message.question}</p>
                <p><strong>SecureDeploy assistant:</strong></p>
                {message.pending ? <p role="status">Thinking...</p> : message.failed ? (
                  <p>No answer received. You can retry your question below.</p>
                ) : message.answer.split(/\n\s*\n/).map((paragraph, paragraphIndex) => <p key={paragraphIndex}>{paragraph}</p>)}
              </li>
            ))}
          </ol>
        )}
      </section>

      <ErrorList errors={errors} />
      <form onSubmit={handleSubmit}>
        <div>
          <label htmlFor="question">Your question</label>
          <textarea
            id="question"
            name="question"
            value={formData.question}
            onChange={handleChange}
            maxLength={1000}
            required
            disabled={submitting}
          />
        </div>
        <button type="submit" disabled={submitting || !formData.question.trim()}>{submitting ? 'Sending...' : 'Send question'}</button>{' '}
        <button type="button" onClick={handleClear} disabled={submitting}>Clear chat</button>
      </form>
    </section>
  )
}

export default Help
