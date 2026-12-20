import { useState } from 'react'
import { askQuestion } from '../../services/HelpServices'

// Shared by the Help page and the chat widget.
function useHelpChat() {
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

  return { formData, messages, submitting, errors, handleChange, handleSubmit, handleClear }
}

export default useHelpChat
