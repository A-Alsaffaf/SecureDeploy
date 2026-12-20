import { useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router'
import { signIn, getAuthDestination } from '../../services/AuthServices'
import ErrorList from '../../components/ErrorList'
import GoogleSignInButton from '../../components/GoogleSignInButton'
import './Auth.css'

function SignIn({ setUser }) {
  const navigate = useNavigate()
  const location = useLocation()
  const [formData, setFormData] = useState({
    username: '',
    password: '',
  })
  const [errors, setErrors] = useState(null)
  const [pending, setPending] = useState(false)
  const [googlePending, setGooglePending] = useState(false)

  function handleChange(event) {
    setErrors(null)
    setFormData({ ...formData, [event.target.name]: event.target.value })
  }

  async function handleSubmit(event) {
    event.preventDefault()
    if (pending || googlePending) return
    setPending(true)
    setErrors(null)
    try {
      const signedInUser = await signIn(formData)
      setUser(signedInUser)
      navigate(getAuthDestination(signedInUser, location.state?.from), { replace: true })
    } catch (err) {
      setErrors(err.response?.data || 'Login failed')
    } finally {
      setPending(false)
    }
  }

  return (
    <section className="card auth-card">
      <div className="auth-head">
        <h1 className="auth-title">Log in</h1>
        <p className="muted auth-sub">Welcome back. Log in to see your projects and scans.</p>
      </div>
      <ErrorList errors={errors} />
      <form onSubmit={handleSubmit}>
        <div className="f">
          <label htmlFor="username">Username</label>
          <input
            className="in"
            id="username"
            type="text"
            name="username"
            value={formData.username}
            onChange={handleChange}
            required
            autoComplete="username"
          />
        </div>
        <div className="f">
          <label htmlFor="password">Password</label>
          <input
            className="in"
            id="password"
            type="password"
            name="password"
            value={formData.password}
            onChange={handleChange}
            required
            autoComplete="current-password"
          />
        </div>
        <button className="btn btn-p" type="submit" disabled={pending || googlePending}>{pending ? 'Logging in...' : 'Log in'}</button>
      </form>
      {!pending && (
        <>
          <div className="auth-or" aria-hidden="true"><span className="muted">OR</span></div>
          <GoogleSignInButton setUser={setUser} onPendingChange={setGooglePending} />
        </>
      )}
      <p className="muted auth-foot">Don&apos;t have an account? <Link to="/signup">Sign up</Link>.</p>
    </section>
  )
}

export default SignIn
