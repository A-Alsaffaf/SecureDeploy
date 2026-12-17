import axios from 'axios'

const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000/api'

export const tokens = {
  get access() { return localStorage.getItem('access') },
  get refresh() { return localStorage.getItem('refresh') },
  save({ access, refresh }) {
    if (access) localStorage.setItem('access', access)
    if (refresh) localStorage.setItem('refresh', refresh)
  },
  clear() {
    localStorage.removeItem('access')
    localStorage.removeItem('refresh')
  },
}

const api = axios.create({ baseURL: API_URL })
let refreshPromise = null

function addAuthToken(config) {
  if (tokens.access) config.headers.Authorization = `Bearer ${tokens.access}`
  return config
}

async function refreshAccessToken(refreshToken) {
  try {
    const response = await axios.post(`${API_URL}/auth/refresh/`, { refresh: refreshToken })
    if (tokens.refresh !== refreshToken) throw new Error('The session changed during refresh.')
    tokens.save(response.data)
    return response.data.access
  } catch (error) {
    if (error.response?.status === 401 && tokens.refresh === refreshToken) tokens.clear()
    throw error
  } finally {
    refreshPromise = null
  }
}

async function retryRequest(error) {
  const original = error.config
  const authRequest = /^\/?auth\/(login|signup|google|refresh)\//.test(original?.url || '')
  if (error.response?.status !== 401 || !original || authRequest || original._retried || !tokens.refresh) {
    throw error
  }

  original._retried = true
  // A different request may already have refreshed this token.
  if (tokens.access && original.headers.Authorization !== `Bearer ${tokens.access}`) {
    original.headers.Authorization = `Bearer ${tokens.access}`
    return api(original)
  }

  // Requests that fail together share one refresh request.
  if (!refreshPromise) refreshPromise = refreshAccessToken(tokens.refresh)
  const access = await refreshPromise
  original.headers.Authorization = `Bearer ${access}`
  return api(original)
}

api.interceptors.request.use(addAuthToken)
api.interceptors.response.use((response) => response, retryRequest)

export default api
