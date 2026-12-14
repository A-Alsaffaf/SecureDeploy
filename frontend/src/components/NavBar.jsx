// Replaces the <nav> in base.html
import { Link, useNavigate } from 'react-router-dom'
import { useAuth } from '../services/auth'

export default function NavBar() {
  const { user, loading, logout } = useAuth()
  const navigate = useNavigate()

  const handleLogout = async () => {
    try {
      await logout()
    } catch {
      // Local session is cleared by logout even if the API is unavailable.
    } finally {
      navigate('/')
    }
  }

  return (
    <nav aria-label="Main navigation">
      <Link to="/">Homepage</Link>
      {loading ? <span role="status">Loading navigation...</span> : user ? (
        <>
          <Link to="/dashboard">Dashboard</Link>
          <Link to="/projects">Projects</Link>
          <Link to="/feedback">Submit feedback</Link>
          <Link to="/feedback/mine">My feedback</Link>
          <Link to="/help">Help</Link>
          {user.is_staff && (
            <>
              <Link to="/admin">Admin dashboard</Link>
              <Link to="/admin/project-analysis">Project analysis</Link>
              <Link to="/admin/common-risks">Common risks</Link>
              <Link to="/admin/rules">Scan rules</Link>
              <Link to="/admin/feedback">Review feedback</Link>
            </>
          )}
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
