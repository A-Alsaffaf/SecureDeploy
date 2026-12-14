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
let refreshPromise = null

api.interceptors.request.use((config) => {
  if (tokens.access) config.headers.Authorization = `Bearer ${tokens.access}`
  return config
})

api.interceptors.response.use(
  (res) => res,
  async (error) => {
    const original = error.config
    const authRequest = /^\/?auth\/(login|signup|google|refresh)\//.test(original?.url || '')
    if (error.response?.status === 401 && original && !authRequest && !original._retried && tokens.refresh) {
      original._retried = true
      // A late 401 may belong to a token another request has already refreshed.
      if (tokens.access && original.headers.Authorization !== `Bearer ${tokens.access}`) {
        original.headers.Authorization = `Bearer ${tokens.access}`
        return api(original)
      }

      if (!refreshPromise) {
        const refreshToken = tokens.refresh
        refreshPromise = axios.post(`${API_URL}/auth/refresh/`, { refresh: refreshToken })
          .then(({ data }) => {
            if (tokens.refresh !== refreshToken) throw new Error('The session changed during refresh.')
            tokens.save(data)
            return data.access
          })
          .catch((refreshError) => {
            if (refreshError.response?.status === 401 && tokens.refresh === refreshToken) tokens.clear()
            throw refreshError
          })
          .finally(() => { refreshPromise = null })
      }

      // All failed requests wait for the same rotating refresh token exchange.
      const access = await refreshPromise
      original.headers.Authorization = `Bearer ${access}`
      return api(original)
    }
    return Promise.reject(error)
  },
)

export default api
