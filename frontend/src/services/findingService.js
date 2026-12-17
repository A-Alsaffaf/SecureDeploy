import api from './api'

async function getFindingById(findingId) {
  const response = await api.get(`/findings/${findingId}/`)
  return response.data
}

async function updateFindingStatus(findingId, status) {
  const response = await api.put(`/findings/${findingId}/`, { status })
  return response.data
}

async function explainFinding(findingId) {
  const response = await api.post(`/findings/${findingId}/explain/`, {})
  return response.data
}

export { getFindingById, updateFindingStatus, explainFinding }
