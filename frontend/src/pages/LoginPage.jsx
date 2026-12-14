// Replaces registration/login.html (Django's built-in LoginView + {{ form.as_p }})
import { useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { useAuth } from '../services/auth'
import ErrorList from '../components/ErrorList'

export default function LoginPage() {
  const { login } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const [form, setForm] = useState({ username: '', password: '' })
  const [errors, setErrors] = useState(null)

  const handleSubmit = async (e) => {
    e.preventDefault()
    try {
      await login(form.username, form.password)
      // Go back to the page that sent us here (the old ?next=), else the dashboard (old LOGIN_REDIRECT_URL)
      navigate(location.state?.from || '/dashboard', { replace: true })
    } catch (err) {
      setErrors(err.response?.data || 'Login failed')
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
        <button type="submit">Log in</button>
      </form>
      <p>Don&apos;t have an account? <Link to="/signup">Sign up</Link>.</p>
    </section>
  )
}
