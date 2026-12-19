import api from './api'

async function fetchAdminOverview() {
    const response = await api.get('/admin/analytics/overview/')
    return response.data
}

async function fetchCommonRisks() {
    const response = await api.get('/admin/analytics/common-risks/')
    return response.data
}

export {
    fetchAdminOverview,
    fetchCommonRisks,
}
