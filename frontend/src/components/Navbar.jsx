import { Link, NavLink } from 'react-router'
import Logo from './common/Logo'

function Navbar({ user, loading, handleLogout }) {
  return (
    <nav className="nav" aria-label="Main navigation">
      <Link className="nav-brand" to="/"><Logo spin size={26} />SecureDeploy</Link>
      {!loading && user?.is_staff && <span className="badge sev-info">Admin</span>}
      <NavLink to="/" end>Homepage</NavLink>
      {loading ? <span role="status">Loading navigation...</span> : user ? (
        <>
          {user.is_staff ? (
            <>
              <NavLink to="/admin" end>Admin dashboard</NavLink>
              <NavLink to="/admin/project-analysis">Project analysis</NavLink>
              <NavLink to="/admin/common-risks">Common risks</NavLink>
              <NavLink to="/admin/rules">Scan rules</NavLink>
              <NavLink to="/admin/feedback">Review feedback</NavLink>
            </>
          ) : (
            <>
              <NavLink to="/dashboard">Dashboard</NavLink>
              <NavLink to="/projects">Projects</NavLink>
              <NavLink to="/feedback" end>Submit feedback</NavLink>
              <NavLink to="/feedback/mine">My feedback</NavLink>
              <NavLink to="/help">Help</NavLink>
            </>
          )}
          <button className="btn btn-s" onClick={handleLogout}>Logout</button>
        </>
      ) : (
        <>
          <NavLink className="nav-push" to="/login">Login</NavLink>
          <NavLink className="btn btn-p btn-s" to="/signup">SignUp</NavLink>
        </>
      )}
    </nav>
  )
}

export default Navbar
