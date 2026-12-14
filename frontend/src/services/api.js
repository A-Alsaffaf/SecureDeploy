// One shared axios instance for the whole app.
// 1. Adds "Authorization: Bearer <access token>" to every request
//    (replaces the session cookie Django used to send automatically)
// 2. If the access token has expired (401), swaps the refresh token for a new pair once, then retries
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

api.interceptors.request.use((config) => {
  if (tokens.access) config.headers.Authorization = `Bearer ${tokens.access}`
  return config
})

api.interceptors.response.use(
  (res) => res,
  async (error) => {
    const original = error.config
    if (error.response?.status === 401 && tokens.refresh && !original._retried) {
      original._retried = true
      try {
        // ROTATE_REFRESH_TOKENS is on, so this returns a new access AND a new refresh token
        const { data } = await axios.post(`${API_URL}/auth/refresh/`, { refresh: tokens.refresh })
        tokens.save(data)
        original.headers.Authorization = `Bearer ${data.access}`
        return api(original)
      } catch {
        tokens.clear()
      }
    }
    return Promise.reject(error)
  },
)

export default api
