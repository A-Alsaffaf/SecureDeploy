import api, { tokens } from './api'

async function getUser() {
    if (!tokens.access && !tokens.refresh) return null
    try {
        const response = await api.get('/auth/me/')
        return response.data
    } catch (error) {
        if (error.response?.status === 401) tokens.clear()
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

function getAuthDestination(user, from) {
    if (typeof from === 'string' && from.startsWith('/') && !from.startsWith('//') && !/[\\\s]/.test(from)) {
        const destination = new URL(from, 'http://local')
        const adminPage = /^\/admin(?:\/|$)/i.test(destination.pathname)
        const guestPage = /^\/(?:login|signup)\/?$/i.test(destination.pathname)
        if (destination.origin === 'http://local' && !guestPage && (!adminPage || user?.is_staff)) {
            return destination.pathname + destination.search + destination.hash
        }
    }
    return user?.is_staff ? '/admin' : '/dashboard'
}

export {
    getUser,
    signIn,
    signUp,
    googleSignIn,
    logout,
    getAuthDestination,
}
