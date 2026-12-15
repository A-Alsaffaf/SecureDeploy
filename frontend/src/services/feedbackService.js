import api from './api'

async function submitFeedback(formData) {
  const response = await api.post('/feedback/submit/', formData)
  return response.data
}

async function getMyFeedback() {
  const response = await api.get('/feedback/mine/')
  return response.data
}

export { submitFeedback, getMyFeedback }
