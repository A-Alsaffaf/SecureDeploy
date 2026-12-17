import api from './api'

async function fetchDashboard() {
    const response = await api.get('/dashboard/')
    return response.data
}

export {
    fetchDashboard,
}
