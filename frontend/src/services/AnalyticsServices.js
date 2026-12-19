import api from './api'

async function fetchAdminOverview() {
    const response = await api.get('/admin/analytics/overview/')
    return response.data
}

export {
    fetchAdminOverview,
}
