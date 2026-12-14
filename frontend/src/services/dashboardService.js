import api from './api'

async function getDashboard() {
  const response = await api.get('/dashboard/')
  return response.data
}

export { getDashboard }
