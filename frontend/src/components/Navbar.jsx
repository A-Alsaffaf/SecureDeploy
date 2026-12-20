import { Link } from 'react-router'

function Navbar({ user, loading, handleLogout }) {
  return (
    <nav className="nav" aria-label="Main navigation">
      <Link to="/">Homepage</Link>
      {loading ? <span role="status">Loading navigation...</span> : user ? (
        <>
          {user.is_staff ? (
            <>
              <Link to="/admin">Admin dashboard</Link>
              <Link to="/admin/project-analysis">Project analysis</Link>
              <Link to="/admin/common-risks">Common risks</Link>
              <Link to="/admin/rules">Scan rules</Link>
              <Link to="/admin/feedback">Review feedback</Link>
            </>
          ) : (
            <>
              <Link to="/dashboard">Dashboard</Link>
              <Link to="/projects">Projects</Link>
              <Link to="/feedback">Submit feedback</Link>
              <Link to="/feedback/mine">My feedback</Link>
              <Link to="/help">Help</Link>
            </>
          )}
          <button onClick={handleLogout}>Logout</button>
        </>
      ) : (
        <>
          <Link to="/login">Login</Link>
          <Link to="/signup">SignUp</Link>
        </>
      )}
    </nav>
  )
}

export default Navbar
