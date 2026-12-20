import ErrorList from '../../components/ErrorList'
import AiText from '../../components/common/AiText'
import useHelpChat from '../../components/common/useHelpChat'
import './Help.css'

function Help() {
  const { formData, messages, submitting, errors, handleChange, handleSubmit, handleClear } = useHelpChat()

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
