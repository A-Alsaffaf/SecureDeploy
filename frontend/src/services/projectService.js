import api from './api'

async function getAllProjects() {
  const response = await api.get('/projects/')
  return response.data
}

async function getProjectById(projectId) {
  const response = await api.get(`/projects/${projectId}/`)
  return response.data
}

async function createProject(formData) {
  const response = await api.post('/projects/', formData)
  return response.data
}

async function updateProjectById(projectId, formData) {
  const response = await api.patch(`/projects/${projectId}/`, formData)
  return response.data
}

async function deleteProjectById(projectId) {
  const response = await api.delete(`/projects/${projectId}/`)
  return response.data
}

export { getAllProjects, getProjectById, createProject, updateProjectById, deleteProjectById }
