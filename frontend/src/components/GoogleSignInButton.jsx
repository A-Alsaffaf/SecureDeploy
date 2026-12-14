import { useEffect, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { googleSignIn, getAuthDestination } from '../services/authService'
import { loadGoogleIdentity, renderGoogleButton } from '../services/googleService'
import ErrorList from './ErrorList'

function GoogleSignInButton({ setUser, onPendingChange }) {
  const navigate = useNavigate()
  const location = useLocation()
  const container = useRef(null)
  const submitting = useRef(false)
  const handlers = useRef({ setUser, navigate, onPendingChange, from: location.state?.from })
  const [loading, setLoading] = useState(true)
  const [pending, setPending] = useState(false)
  const [errors, setErrors] = useState(null)
  const clientId = import.meta.env.VITE_GOOGLE_CLIENT_ID

  useEffect(() => {
    handlers.current = { setUser, navigate, onPendingChange, from: location.state?.from }
  }, [setUser, navigate, onPendingChange, location.state?.from])

  useEffect(() => {
    if (!clientId) return
    let active = true
    let dispose

    async function handleCredential(response) {
      if (!active || submitting.current) return
      if (!response.credential) {
        setErrors('Google did not return a sign-in credential. Please try again.')
        return
      }
      submitting.current = true
      setPending(true)
      handlers.current.onPendingChange?.(true)
      setErrors(null)
      try {
        const user = await googleSignIn(response.credential)
        handlers.current.setUser(user)
        if (active) handlers.current.navigate(getAuthDestination(user, handlers.current.from), { replace: true })
      } catch (error) {
        if (active) setErrors(error.response?.data || 'Google sign-in failed. Please try again.')
      } finally {
        submitting.current = false
        if (active) {
          setPending(false)
          handlers.current.onPendingChange?.(false)
        }
      }
    }

    loadGoogleIdentity().then((identity) => {
      if (!active) return
      dispose = renderGoogleButton(identity, container.current, clientId, handleCredential)
      setLoading(false)
    }).catch((error) => {
      if (active) {
        setLoading(false)
        setErrors(error.message)
      }
    })

    return () => {
      active = false
      dispose?.()
    }
  }, [clientId])

  if (!clientId) return <p>Google sign-in is currently unavailable. You can still use your username and password.</p>

  return (
    <div>
      <ErrorList errors={errors} />
      {loading && <p role="status">Loading Google sign-in...</p>}
      {pending && <p role="status">Signing in with Google...</p>}
      <div ref={container} hidden={pending} />
    </div>
  )
}

export default GoogleSignInButton
