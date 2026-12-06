// Replaces the <nav> in base.html
import { Link, useNavigate } from 'react-router-dom'
import { useAuth } from '../api/auth'

export default function NavBar() {
  const { user, logout } = useAuth()
  const navigate = useNavigate()

  const handleLogout = async () => {
    await logout()
    navigate('/') // was LOGOUT_REDIRECT_URL = '/'
  }

  return (
    <nav>
      <Link to="/">Homepage</Link>
      {user ? (
        <>
          <Link to="/dashboard">Dashboard</Link>
          <button onClick={handleLogout}>Logout</button>
        </>
      ) : (
        <>
          <Link to="/login">Login</Link>
          <Link to="/signup">Signup</Link>
        </>
      )}
    </nav>
  )
}
