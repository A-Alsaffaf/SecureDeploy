import { Link } from 'react-router'
import './PageNotFound.css'

function PageNotFound() {
  return (
    <section className="not-found">
      <span className="mono muted">404</span>
      <h1 className="not-found-title">Page not found</h1>
      <p className="muted not-found-text">The page you&apos;re looking for doesn&apos;t exist.</p>
      <Link className="btn" to="/">Back to homepage</Link>
    </section>
  )
}

export default PageNotFound
