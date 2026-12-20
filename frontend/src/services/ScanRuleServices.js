import api from './api'

async function fetchScanRules() {
    const response = await api.get('/scan-rules/')
    return response.data
}

async function createScanRule(data) {
    const response = await api.post('/scan-rules/', data)
    return response.data
}

async function updateScanRule(ruleId, data) {
    const response = await api.put(`/scan-rules/${ruleId}/`, data)
    return response.data
}

async function deleteScanRule(ruleId) {
    const response = await api.delete(`/scan-rules/${ruleId}/`)
    return response.data
}

export {
    fetchScanRules,
    createScanRule,
    updateScanRule,
    deleteScanRule,
}
