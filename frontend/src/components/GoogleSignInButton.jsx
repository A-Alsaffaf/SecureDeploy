import { useEffect, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router'
import { googleSignIn, getAuthDestination } from '../services/AuthServices'
import { loadGoogleIdentity, renderGoogleButton } from '../services/GoogleServices'
import ErrorList from './ErrorList'

function GoogleSignInButton({ setUser, onPendingChange }) {
  const navigate = useNavigate()
  const location = useLocation()
  const container = useRef(null)
  const [loading, setLoading] = useState(true)
  const [pending, setPending] = useState(false)
  const [errors, setErrors] = useState(null)
  const clientId = import.meta.env.VITE_GOOGLE_CLIENT_ID
  const from = location.state?.from

  useEffect(() => {
    if (!clientId) return
    let active = true
    let submitting = false
    let dispose

    async function handleCredential(response) {
      if (!active || submitting) return
      if (!response.credential) {
        setErrors('Google did not return a sign-in credential. Please try again.')
        return
      }
      submitting = true
      setPending(true)
      onPendingChange?.(true)
      setErrors(null)
      try {
        const user = await googleSignIn(response.credential)
        setUser(user)
        if (active) navigate(getAuthDestination(user, from), { replace: true })
      } catch (error) {
        if (active) setErrors(error.response?.data || 'Google sign-in failed. Please try again.')
      } finally {
        submitting = false
        if (active) {
          setPending(false)
          onPendingChange?.(false)
        }
      }
    }

    async function getGoogleIdentity() {
      try {
        const identity = await loadGoogleIdentity()
        if (!active) return
        dispose = renderGoogleButton(identity, container.current, clientId, handleCredential)
      } catch (error) {
        if (active) setErrors(error.message)
      } finally {
        if (active) setLoading(false)
      }
    }

    getGoogleIdentity()

    return () => {
      active = false
      dispose?.()
    }
  }, [clientId, setUser, navigate, onPendingChange, from])

  if (!clientId) return <p className="muted google-signin">Google sign-in is currently unavailable. You can still use your username and password.</p>

  return (
    <div className="google-signin">
      <ErrorList errors={errors} />
      {loading && <p role="status">Loading Google sign-in...</p>}
      {pending && <p role="status">Signing in with Google...</p>}
      <div ref={container} hidden={pending} />
    </div>
  )
}

export default GoogleSignInButton
