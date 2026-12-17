import api from './api'

async function submitFeedback(formData) {
    const response = await api.post('/feedback/submit/', formData)
    return response.data
}

async function fetchMyFeedback() {
    const response = await api.get('/feedback/mine/')
    return response.data
}

async function fetchAllFeedback() {
    const response = await api.get('/feedback/')
    return response.data
}

async function updateFeedbackStatus(feedbackId, formData) {
    const response = await api.put(`/feedback/${feedbackId}/`, formData)
    return response.data
}

export {
    submitFeedback,
    fetchMyFeedback,
    fetchAllFeedback,
    updateFeedbackStatus,
}
