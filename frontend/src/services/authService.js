import api, { tokens } from './api'

async function getUser() {
  if (!tokens.access && !tokens.refresh) return null
  try {
    const response = await api.get('/auth/me/')
    return response.data
  } catch (error) {
    tokens.clear()
    throw error
  }
}

async function signIn(formData) {
  const response = await api.post('/auth/login/', formData)
  tokens.save(response.data)
  return getUser()
}

async function signUp(formData) {
  const response = await api.post('/auth/signup/', formData)
  tokens.save(response.data)
  return response.data.user
}

async function googleSignIn(credential) {
  const response = await api.post('/auth/google/', { credential })
  tokens.save(response.data)
  return response.data.user
}

async function logout() {
  try {
    await api.post('/auth/logout/', { refresh: tokens.refresh })
  } finally {
    tokens.clear()
  }
}

export { getUser, signIn, signUp, googleSignIn, logout }
