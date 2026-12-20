import { useState } from 'react'
import { askQuestion } from '../../services/HelpServices'
import ErrorList from '../../components/ErrorList'
import AiText from '../../components/common/AiText'
import './Help.css'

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
    <section className="page page-mid">
      <div className="stack">
        <h1>Help chatbot</h1>
        <p className="muted">Ask about SecureDeploy projects, scans, findings, reports, or feedback.</p>
        <p className="muted small">The assistant cannot access your account or private scan results. For a finding explanation, use its finding detail page.</p>
        <p className="muted small">The assistant can follow your recent conversation. This chat clears when you leave the page.</p>
      </div>

      <section className="card help-chat" aria-labelledby="help-conversation-title" aria-live="polite">
        <h2 id="help-conversation-title" className="help-chat-title">Conversation</h2>
        {messages.length === 0 ? <p className="muted help-empty">No questions yet. Ask a question below to get started.</p> : (
          <ol className="list-plain help-log">
            {messages.map((message, index) => (
              <li key={index} className="help-turn">
                <p className="help-me"><strong>You:</strong> {message.question}</p>
                <div className="help-bot">
                  <p><strong>SecureDeploy assistant:</strong></p>
                  {message.pending ? <p role="status">Thinking...</p> : message.failed ? (
                    <p className="muted">No answer received. You can retry your question below.</p>
                  ) : <AiText text={message.answer} />}
                </div>
              </li>
            ))}
          </ol>
        )}
      </section>

      <ErrorList errors={errors} />
      <form className="card form-card" onSubmit={handleSubmit}>
        <div className="f">
          <label htmlFor="question">Your question</label>
          <textarea
            className="in"
            id="question"
            name="question"
            value={formData.question}
            onChange={handleChange}
            maxLength={1000}
            required
            disabled={submitting}
          />
        </div>
        <p className="actions help-actions">
          <button className="btn btn-p" type="submit" disabled={submitting || !formData.question.trim()}>{submitting ? 'Sending...' : 'Send question'}</button>{' '}
          <button className="btn" type="button" onClick={handleClear} disabled={submitting}>Clear chat</button>
        </p>
      </form>
    </section>
  )
}

export default Help
