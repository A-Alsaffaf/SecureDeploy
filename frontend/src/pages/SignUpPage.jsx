// Replaces registration/signup.html (UserCreationForm rendered with {{ form.as_p }})
import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useAuth } from '../services/auth'
import ErrorList from '../components/ErrorList'

export default function SignUpPage() {
  const { signup } = useAuth()
  const navigate = useNavigate()
  const [form, setForm] = useState({ username: '', password: '', password_confirm: '' })
  const [errors, setErrors] = useState(null)

  const update = (field) => (e) => setForm({ ...form, [field]: e.target.value })

  const handleSubmit = async (e) => {
    e.preventDefault()
    try {
      await signup(form.username, form.password, form.password_confirm)
      navigate('/dashboard')
    } catch (err) {
      // e.g. {"password": ["This password is too common."]} — same validators as UserCreationForm
      setErrors(err.response?.data || 'Sign up failed')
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
        <button type="submit">Sign up</button>
      </form>
      <p>Already have an account? <Link to="/login">Log in</Link>.</p>
    </section>
  )
}
