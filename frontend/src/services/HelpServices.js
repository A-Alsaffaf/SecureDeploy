import api from './api'

async function askQuestion(formData) {
    const response = await api.post('/ai/faq/', formData)
    return response.data
}

export {
    askQuestion,
}
