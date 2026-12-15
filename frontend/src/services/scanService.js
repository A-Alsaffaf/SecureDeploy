import api from './api'

async function getAllScans() {
  const response = await api.get('/scans/')
  return response.data
}

async function getScansByProjectId(projectId) {
  const response = await api.get('/scans/', { params: { project: projectId } })
  return response.data
}

export { getAllScans, getScansByProjectId }
