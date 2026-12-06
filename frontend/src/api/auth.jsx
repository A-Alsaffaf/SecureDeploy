// Replaces Django's `user` template variable and {% if user.is_authenticated %}.
// Any component can call useAuth() to get { user, login, signup, logout }.
import { createContext, useContext, useEffect, useState } from 'react'
import api, { tokens } from './client'

const AuthContext = createContext(null)

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null)
  const [loading, setLoading] = useState(true)

  // On page load: if we still have a token, ask Django who we are (GET /api/auth/me/)
  useEffect(() => {
    if (!tokens.access) return setLoading(false)
    api.get('/auth/me/')
      .then((res) => setUser(res.data))
      .catch(() => tokens.clear())
      .finally(() => setLoading(false))
  }, [])

  const login = async (username, password) => {
    const { data } = await api.post('/auth/login/', { username, password }) // -> {access, refresh}
    tokens.save(data)
    const me = await api.get('/auth/me/')
    setUser(me.data)
  }

  const signup = async (username, password, password_confirm) => {
    // Signup returns tokens too, so the user is logged in immediately —
    // same as login(request, user) in the original signup view.
    const { data } = await api.post('/auth/signup/', { username, password, password_confirm })
    tokens.save(data)
    setUser(data.user)
  }

  const logout = async () => {
    try {
      await api.post('/auth/logout/', { refresh: tokens.refresh }) // blacklist on the server
    } finally {
      tokens.clear() // forget in the browser
      setUser(null)
    }
  }

  return (
    <AuthContext.Provider value={{ user, loading, login, signup, logout }}>
      {children}
    </AuthContext.Provider>
  )
}

export const useAuth = () => useContext(AuthContext)
