import { Link, Navigate } from 'react-router'
import { getAuthDestination } from '../services/AuthServices'
import Logo from '../components/common/Logo'
import './Homepage.css'

function Homepage({ user, loading }) {
  if (loading) return <p role="status">Loading...</p>
  if (user) return <Navigate to={getAuthDestination(user)} replace />

  return (
    <section className="home">
      <div className="home-hero">
        <Logo spin size={72} />
        <span className="badge sev-info">Semgrep · TruffleHog · Trivy · ClamAV</span>
        <h1 className="home-title">SecureDeploy</h1>
        <p className="home-tagline">Check your code for security issues before you deploy.</p>
        <p className="muted home-intro">
          Upload your project, run a Basic or Advanced security scan, and review
          code issues, vulnerable dependencies, exposed secrets, and malware findings.
        </p>
        <p className="home-actions">
          <Link className="btn btn-p" to="/signup">Sign up</Link>{' '}
          <Link className="btn" to="/login">Log in</Link>
        </p>
      </div>

      <ul className="home-features" aria-label="What SecureDeploy checks">
        <li className="card home-feature">
          <svg className="home-icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true"><path d="M8 6l-6 6 6 6M16 6l6 6-6 6" /></svg>
          <strong>Code issues</strong>
          <span className="muted">Semgrep finds injection, XSS and unsafe patterns.</span>
        </li>
        <li className="card home-feature">
          <svg className="home-icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true"><circle cx="8" cy="15" r="4" /><path d="M11 12l9-9M17 6l3 3" /></svg>
          <strong>Leaked secrets</strong>
          <span className="muted">TruffleHog spots keys and tokens left in the code.</span>
        </li>
        <li className="card home-feature">
          <svg className="home-icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true"><path d="M21 8l-9-5-9 5 9 5 9-5zM3 13l9 5 9-5" /></svg>
          <strong>Vulnerable packages</strong>
          <span className="muted">Trivy checks dependencies against known CVEs.</span>
        </li>
        <li className="card home-feature">
          <svg className="home-icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true"><path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z" /><path d="M12 8v5M12 16h.01" /></svg>
          <strong>Malware</strong>
          <span className="muted">ClamAV scans every file in the upload.</span>
        </li>
      </ul>

      <ol className="home-steps">
        <li className="card home-step">Create an account and upload your project archive.</li>
        <li className="card home-step">Choose a scan level and follow its progress.</li>
        <li className="card home-step">Review findings, track your security score, and download a PDF report.</li>
      </ol>
    </section>
  )
}

export default Homepage
