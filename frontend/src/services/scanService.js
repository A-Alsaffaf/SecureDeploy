import api from './api'

async function getScansByProjectId(projectId) {
  const response = await api.get('/scans/', { params: { project: projectId } })
  return response.data
}

export { getScansByProjectId }
