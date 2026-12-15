import api from './api'

async function getDashboard() {
  const [dashboardResponse, projectsResponse, scansResponse] = await Promise.all([
    api.get('/dashboard/'),
    api.get('/projects/'),
    api.get('/scans/'),
  ])

  return {
    message: dashboardResponse.data.message,
    projects: projectsResponse.data,
    scans: scansResponse.data,
  }
}

export { getDashboard }
