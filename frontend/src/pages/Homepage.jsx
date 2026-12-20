import { Link, Navigate } from 'react-router'
import { getAuthDestination } from '../services/AuthServices'
import Logo from '../components/common/Logo'

function Homepage({ user, loading }) {
  if (loading) return <p role="status">Loading...</p>
  if (user) return <Navigate to={getAuthDestination(user)} replace />

  return (
    <section>
      <Logo spin size={72} />
      <h1>SecureDeploy</h1>
      <p>Check your code for security issues before you deploy.</p>
      <p>
        Upload your project, run a Basic or Advanced security scan, and review
        code issues, vulnerable dependencies, exposed secrets, and malware findings.
      </p>
      <ol>
        <li>Create an account and upload your project archive.</li>
        <li>Choose a scan level and follow its progress.</li>
        <li>Review findings, track your security score, and download a PDF report.</li>
      </ol>
      <p>
        <Link to="/signup">Sign up</Link>{' '}
        <Link to="/login">Log in</Link>
      </p>
    </section>
  )
}

export default Homepage
