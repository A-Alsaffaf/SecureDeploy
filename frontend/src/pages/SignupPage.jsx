// Replaces registration/signup.html (UserCreationForm rendered with {{ form.as_p }})
import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { signUp } from '../services/authService'
import ErrorList from '../components/ErrorList'
import GoogleSignInButton from '../components/GoogleSignInButton'
import { getAuthDestination } from '../services/authRedirect'

export default function SignupPage({ setUser }) {
  const navigate = useNavigate()
  const [form, setForm] = useState({ username: '', password: '', password_confirm: '' })
  const [errors, setErrors] = useState(null)
  const [pending, setPending] = useState(false)
  const [googlePending, setGooglePending] = useState(false)

  const update = (field) => (e) => setForm({ ...form, [field]: e.target.value })

  const handleSubmit = async (e) => {
    e.preventDefault()
    if (pending || googlePending) return
    setPending(true)
    setErrors(null)
    try {
      const user = await signUp(form)
      setUser(user)
      navigate(getAuthDestination(user), { replace: true })
    } catch (err) {
      // e.g. {"password": ["This password is too common."]} — same validators as UserCreationForm
      setErrors(err.response?.data || 'Sign up failed')
    } finally {
      setPending(false)
    }
  }

  return (
    <section className="card auth-card">
      <h1>Create an account</h1>
      <ErrorList errors={errors} />
      <form onSubmit={handleSubmit}>
        <label>Username
          <input value={form.username} onChange={update('username')} required autoComplete="username" />
        </label>
        <label>Password
          <input type="password" value={form.password} onChange={update('password')} required autoComplete="new-password" />
        </label>
        <label>Confirm password
          <input type="password" value={form.password_confirm} onChange={update('password_confirm')} required autoComplete="new-password" />
        </label>
        <button type="submit" disabled={pending || googlePending}>{pending ? 'Creating account...' : 'Sign up'}</button>
      </form>
      {!pending && <GoogleSignInButton setUser={setUser} onPendingChange={setGooglePending} />}
      <p>Already have an account? <Link to="/login">Log in</Link>.</p>
    </section>
  )
}
