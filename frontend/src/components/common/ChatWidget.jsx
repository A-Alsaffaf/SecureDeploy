import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router'
import ErrorList from '../ErrorList'
import AiText from './AiText'
import Logo from './Logo'
import useHelpChat from './useHelpChat'
import './ChatWidget.css'

function ChatWidget() {
  const [open, setOpen] = useState(false)
  const fabRef = useRef(null)
  const inputRef = useRef(null)
  const bodyRef = useRef(null)
  const { formData, messages, submitting, errors, handleChange, handleSubmit } = useHelpChat()

  function minimize() {
    setOpen(false)
    fabRef.current?.focus()
  }

  useEffect(() => {
    if (!open) return
    function handleKeyDown(event) {
      if (event.key === 'Escape') {
        setOpen(false)
        fabRef.current?.focus()
      }
    }
    document.addEventListener('keydown', handleKeyDown)
    return () => document.removeEventListener('keydown', handleKeyDown)
  }, [open])

  // Focus the input when the panel opens and again once an answer arrives (it is disabled while sending).
  useEffect(() => {
    if (open && !submitting) inputRef.current?.focus()
  }, [open, submitting])

  useEffect(() => {
    if (open && bodyRef.current) bodyRef.current.scrollTop = bodyRef.current.scrollHeight
  }, [open, messages, errors])

  return (
    <div className="chat-dock">
      <section className="chat-panel" id="chat-panel" aria-labelledby="chat-title" hidden={!open}>
        <header className="chat-head">
          <Logo size={30} />
          <div className="chat-head-text">
            <h2 id="chat-title">SecureDeploy assistant</h2>
            <p className="muted chat-sub">Ask about projects, scans, findings, reports or feedback.</p>
          </div>
          <Link className="chat-icon-btn" to="/help" aria-label="Open the full Help page" title="Open full page">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M14 4h6v6M20 4l-8 8M10 6H5a1 1 0 0 0-1 1v12a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-5" /></svg>
          </Link>
          <button className="chat-icon-btn" type="button" onClick={minimize} aria-label="Minimize chat" title="Minimize">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true"><path d="M5 12h14" /></svg>
          </button>
        </header>

        <div className="chat-body" ref={bodyRef} aria-live="polite">
          <p className="muted chat-note">The assistant cannot access your account or private scan results. This chat clears when you reload the page.</p>
          {messages.length > 0 && (
            <ol className="list-plain chat-log">
              {messages.map((message, index) => (
                <li key={index} className="chat-turn">
                  <p className="chat-msg chat-me"><strong>You:</strong> {message.question}</p>
                  <div className="chat-msg chat-bot">
                    <p><strong>SecureDeploy assistant:</strong></p>
                    {message.pending ? <p role="status">Thinking...</p> : message.failed ? (
                      <p className="muted">No answer received. You can retry your question below.</p>
                    ) : <AiText text={message.answer} />}
                  </div>
                </li>
              ))}
            </ol>
          )}
          <ErrorList errors={errors} />
        </div>

        <form className="chat-form" onSubmit={handleSubmit}>
          <label className="sr-only" htmlFor="chat-question">Your question</label>
          <input
            ref={inputRef}
            className="in"
            id="chat-question"
            name="question"
            type="text"
            placeholder="Ask a question…"
            value={formData.question}
            onChange={handleChange}
            maxLength={1000}
            required
            disabled={submitting}
          />
          <button className="btn btn-p chat-send" type="submit" aria-label="Send question" disabled={submitting || !formData.question.trim()}>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6" /></svg>
          </button>
        </form>
      </section>

      <button
        ref={fabRef}
        className="chat-fab"
        type="button"
        aria-controls="chat-panel"
        aria-expanded={open}
        aria-label={open ? 'Minimize help chat' : 'Open help chat'}
        onClick={() => (open ? minimize() : setOpen(true))}
      >
        <svg className="fab-open" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M21 12a8 8 0 0 1-11.6 7.1L4 20l1-4.6A8 8 0 1 1 21 12z" /><path d="M9 11h.01M12 11h.01M15 11h.01" /></svg>
        <svg className="fab-close" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true"><path d="M6 9l6 6 6-6" /></svg>
      </button>
    </div>
  )
}

export default ChatWidget
