// Replaces registration/signup.html (UserCreationForm rendered with {{ form.as_p }})
import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { signUp } from '../services/authService'
import ErrorList from '../components/ErrorList'
import GoogleSignInButton from '../components/GoogleSignInButton'
import { getAuthDestination } from '../services/authRedirect'

function SignupPage({ setUser }) {
  const navigate = useNavigate()
  const [formData, setFormData] = useState({ username: '', password: '', password_confirm: '' })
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
      const signedInUser = await signUp(formData)
      setUser(signedInUser)
      navigate(getAuthDestination(signedInUser), { replace: true })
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
          <input name="username" value={formData.username} onChange={handleChange} required autoComplete="username" />
        </label>
        <label>Password
          <input type="password" name="password" value={formData.password} onChange={handleChange} required autoComplete="new-password" />
        </label>
        <label>Confirm password
          <input type="password" name="password_confirm" value={formData.password_confirm} onChange={handleChange} required autoComplete="new-password" />
        </label>
        <button type="submit" disabled={pending || googlePending}>{pending ? 'Creating account...' : 'Sign up'}</button>
      </form>
      {!pending && <GoogleSignInButton setUser={setUser} onPendingChange={setGooglePending} />}
      <p>Already have an account? <Link to="/login">Log in</Link>.</p>
    </section>
  )
}

export default SignupPage
