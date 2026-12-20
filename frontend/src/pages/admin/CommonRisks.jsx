import { useEffect, useState } from 'react'
import { fetchCommonRisks } from '../../services/AnalyticsServices'
import ErrorList from '../../components/ErrorList'

function mitreLink(cwe) {
  return `https://cwe.mitre.org/data/definitions/${cwe.replace('CWE-', '')}.html`
}

function CommonRisks() {
  const [risks, setRisks] = useState(null)
  const [loading, setLoading] = useState(true)
  const [errors, setErrors] = useState(null)
  const [reload, setReload] = useState(0)

  useEffect(() => {
    let active = true
    setLoading(true)
    setErrors(null)

    async function getRisks() {
      try {
        const data = await fetchCommonRisks()
        if (active) setRisks(data)
      } catch (error) {
        if (active) setErrors(error.response?.data || 'Unable to load common risks. Please try again.')
      } finally {
        if (active) setLoading(false)
      }
    }

    getRisks()
    return () => {
      active = false
    }
  }, [reload])

  if (loading) return <p role="status">Loading common risks...</p>
  if (errors) {
    return (
      <section className="page">
        <h1>Common risks</h1>
        <ErrorList errors={errors} />
        <button className="btn" type="button" onClick={() => setReload(reload + 1)}>Try again</button>
      </section>
    )
  }

  const { top_cwes: topCwes, top_owasp_categories: topOwasp } = risks

  return (
    <>
      <div className="stack">
        <h1>Common risks</h1>
        <p className="muted">The weaknesses found most often across all scanned projects.</p>
      </div>

      <section className="stack" aria-labelledby="risks-cwe-title">
        <h2 id="risks-cwe-title">Top 10 CWEs</h2>
        {topCwes.length === 0 ? <p className="card empty">No CWE data yet. Run a scan to see the most common weaknesses.</p> : (
          <div className="table-wrap">
            <table className="t">
              <thead>
                <tr><th scope="col">Rank</th><th scope="col">CWE</th><th scope="col">Findings</th><th scope="col">Projects affected</th></tr>
              </thead>
              <tbody>
                {topCwes.map((row, index) => (
                  <tr key={row.cwe}>
                    <td className="mono">{index + 1}</td>
                    <td>
                      <a className="mono" href={mitreLink(row.cwe)} target="_blank" rel="noreferrer">{row.cwe}</a>
                      {row.name && <span className="muted">{` · ${row.name}`}</span>}
                    </td>
                    <td>{row.findings}</td>
                    <td>{row.projects}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="stack" aria-labelledby="risks-owasp-title">
        <h2 id="risks-owasp-title">OWASP Top 10 (2021) categories</h2>
        {topOwasp.length === 0 ? <p className="card empty">No OWASP data yet. Run a new scan to see OWASP categories.</p> : (
          <div className="table-wrap">
            <table className="t">
              <thead>
                <tr><th scope="col">Rank</th><th scope="col">Category</th><th scope="col">Findings</th><th scope="col">Projects affected</th></tr>
              </thead>
              <tbody>
                {topOwasp.map((row, index) => (
                  <tr key={row.owasp_category}>
                    <td className="mono">{index + 1}</td>
                    <td><span className="mono">{row.owasp_category}</span> · {row.name}</td>
                    <td>{row.findings}</td>
                    <td>{row.projects}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  )
}

export default CommonRisks
