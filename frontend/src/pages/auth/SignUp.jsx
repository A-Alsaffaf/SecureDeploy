import { useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { signUp, getAuthDestination } from '../../services/AuthServices'
import ErrorList from '../../components/ErrorList'
import GoogleSignInButton from '../../components/GoogleSignInButton'
import './Auth.css'

function SignUp({ setUser }) {
  const navigate = useNavigate()
  const [formData, setFormData] = useState({
    username: '',
    password: '',
    password_confirm: '',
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
      const signedInUser = await signUp(formData)
      setUser(signedInUser)
      navigate(getAuthDestination(signedInUser), { replace: true })
    } catch (err) {
      setErrors(err.response?.data || 'Sign up failed')
    } finally {
      setPending(false)
    }
  }

  return (
    <section className="card auth-card">
      <div className="auth-head">
        <h1 className="auth-title">Create an account</h1>
        <p className="muted auth-sub">Start scanning your projects in a few minutes.</p>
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
            autoComplete="new-password"
          />
        </div>
        <div className="f">
          <label htmlFor="password_confirm">Confirm password</label>
          <input
            className="in"
            id="password_confirm"
            type="password"
            name="password_confirm"
            value={formData.password_confirm}
            onChange={handleChange}
            required
            autoComplete="new-password"
          />
        </div>
        <button className="btn btn-p" type="submit" disabled={pending || googlePending}>{pending ? 'Creating account...' : 'Sign up'}</button>
      </form>
      {!pending && (
        <>
          <div className="auth-or" aria-hidden="true"><span className="muted">OR</span></div>
          <GoogleSignInButton setUser={setUser} onPendingChange={setGooglePending} />
        </>
      )}
      <p className="muted auth-foot">Already have an account? <Link to="/login">Log in</Link>.</p>
    </section>
  )
}

export default SignUp
