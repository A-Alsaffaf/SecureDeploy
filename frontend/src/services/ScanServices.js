import api from './api'

async function fetchAllScans() {
    const response = await api.get('/scans/')
    return response.data
}

async function fetchProjectScans(projectId) {
    const response = await api.get('/scans/', { params: { project: projectId } })
    return response.data
}

export {
    fetchAllScans,
    fetchProjectScans,
}
