import api from './api'

async function fetchAllProjects() {
    const response = await api.get('/projects/')
    return response.data
}

async function fetchOneProject(projectId) {
    const response = await api.get(`/projects/${projectId}/`)
    return response.data
}

async function createNewProject(formData) {
    const response = await api.post('/projects/', formData)
    return response.data
}

async function updateProject(projectId, formData) {
    const response = await api.patch(`/projects/${projectId}/`, formData)
    return response.data
}

async function deleteProject(projectId) {
    const response = await api.delete(`/projects/${projectId}/`)
    return response.data
}

export {
    fetchAllProjects,
    fetchOneProject,
    createNewProject,
    updateProject,
    deleteProject,
}
