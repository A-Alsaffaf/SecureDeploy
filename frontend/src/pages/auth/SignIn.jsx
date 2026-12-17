import { useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router'
import { signIn, getAuthDestination } from '../../services/AuthServices'
import ErrorList from '../../components/ErrorList'
import GoogleSignInButton from '../../components/GoogleSignInButton'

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
      <h1>Log in</h1>
      <ErrorList errors={errors} />
      <form onSubmit={handleSubmit}>
        <div>
          <label htmlFor="username">Username</label>
          <input
            id="username"
            type="text"
            name="username"
            value={formData.username}
            onChange={handleChange}
            required
            autoComplete="username"
          />
        </div>
        <div>
          <label htmlFor="password">Password</label>
          <input
            id="password"
            type="password"
            name="password"
            value={formData.password}
            onChange={handleChange}
            required
            autoComplete="current-password"
          />
        </div>
        <button type="submit" disabled={pending || googlePending}>{pending ? 'Logging in...' : 'Log in'}</button>
      </form>
      {!pending && <GoogleSignInButton setUser={setUser} onPendingChange={setGooglePending} />}
      <p>Don&apos;t have an account? <Link to="/signup">Sign up</Link>.</p>
    </section>
  )
}

export default SignIn
