// Replaces registration/login.html (Django's built-in LoginView + {{ form.as_p }})
import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { signIn } from '../services/authService'
import ErrorList from '../components/ErrorList'
import GoogleSignInButton from '../components/GoogleSignInButton'
import { getAuthDestination } from '../services/authRedirect'

export default function SigninPage({ setUser }) {
  const navigate = useNavigate()
  const [form, setForm] = useState({ username: '', password: '' })
  const [errors, setErrors] = useState(null)
  const [pending, setPending] = useState(false)
  const [googlePending, setGooglePending] = useState(false)

  const handleSubmit = async (e) => {
    e.preventDefault()
    if (pending || googlePending) return
    setPending(true)
    setErrors(null)
    try {
      const user = await signIn(form)
      setUser(user)
      navigate(getAuthDestination(user), { replace: true })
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
        <label>Username
          <input value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} required autoComplete="username" />
        </label>
        <label>Password
          <input type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} required autoComplete="current-password" />
        </label>
        <button type="submit" disabled={pending || googlePending}>{pending ? 'Logging in...' : 'Log in'}</button>
      </form>
      {!pending && <GoogleSignInButton setUser={setUser} onPendingChange={setGooglePending} />}
      <p>Don&apos;t have an account? <Link to="/signup">Sign up</Link>.</p>
    </section>
  )
}
