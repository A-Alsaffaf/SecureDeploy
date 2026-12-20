import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router'
import { downloadScanReport, fetchOneScan, toolName } from '../../services/ScanServices'
import ErrorList from '../../components/ErrorList'
import ScanFindings from '../../components/ScanFindings'
import AiText from '../../components/common/AiText'
import Logo from '../../components/common/Logo'
import ScoreRing from '../../components/common/ScoreRing'
import StatusBadge from '../../components/common/StatusBadge'
import './ScanDetails.css'

const POLL_MS = 3000
// Extra polls after a scan finishes, while the AI summary is still being written (20 x 3 s = about 60 s).
const AI_POLLS = 20
const IN_PROGRESS = ['queued', 'running']
const FINISHED = ['completed', 'partial']
const STATUS_LABELS = {
  queued: 'Queued',
  running: 'Running',
  completed: 'Completed',
  partial: 'Partial',
  failed: 'Failed',
  timed_out: 'Timed out',
  skipped: 'Skipped',
}

function formatTime(value, empty) {
  return value ? <time dateTime={value}>{new Date(value).toLocaleString()}</time> : empty
}

function toolDetail(run) {
  if (run.status === 'failed' || run.status === 'timed_out') return `${run.message} (${run.error_code})`
  if (run.status === 'skipped') return run.reason
  if (run.incomplete) return 'Results incomplete: the output was cut at the size limit.'
  return ''
}

function countFindings(scan) {
  return Object.values(scan.tool_runs?.tools || {}).reduce((sum, run) => sum + (run.saved || 0), 0)
}

// A scan with no findings never gets a summary, so there is nothing to wait for.
function waitingForSummary(scan) {
  return FINISHED.includes(scan.status) && countFindings(scan) > 0 && !scan.ai_summary
}

function ScanDetails() {
  const { scanId } = useParams()
  const [scan, setScan] = useState(null)
  const [loading, setLoading] = useState(true)
  const [errors, setErrors] = useState(null)
  const [reload, setReload] = useState(0)
  const [downloading, setDownloading] = useState(false)
  const [downloadError, setDownloadError] = useState(null)
  const [aiTimedOut, setAiTimedOut] = useState(false)

  useEffect(() => {
    let active = true
    let timer = null
    let aiPolls = 0
    setLoading(true)
    setErrors(null)
    setScan(null)
    setAiTimedOut(false)

    async function poll() {
      try {
        const data = await fetchOneScan(scanId)
        if (!active) return
        setScan(data)
        if (IN_PROGRESS.includes(data.status)) timer = setTimeout(poll, POLL_MS)
        else if (waitingForSummary(data)) {
          if (aiPolls < AI_POLLS) {
            aiPolls += 1
            timer = setTimeout(poll, POLL_MS)
          } else {
            setAiTimedOut(true)
          }
        }
      } catch (error) {
        if (!active) return
        // The scan is already shown: a failed summary check only ends the wait.
        if (aiPolls > 0) setAiTimedOut(true)
        else setErrors(error.response?.status === 404 ? 'Scan not found.' : 'Unable to load the scan. Please try again.')
      } finally {
        if (active) setLoading(false)
      }
    }

    poll()
    return () => {
      active = false
      clearTimeout(timer)
    }
  }, [scanId, reload])

  async function handleDownload() {
    setDownloading(true)
    setDownloadError(null)
    try {
      await downloadScanReport(scan.id)
    } catch {
      setDownloadError('Could not download the report. Please try again.')
    } finally {
      setDownloading(false)
    }
  }

  if (loading) return <p role="status">Loading scan...</p>
  if (errors) {
    return (
      <section className="page">
        <h1>Scan</h1>
        <ErrorList errors={errors} />
        <p className="actions">
          <button className="btn" type="button" onClick={() => setReload(reload + 1)}>Try again</button>{' '}
          <Link className="btn" to="/dashboard">Back to dashboard</Link>
        </p>
      </section>
    )
  }

  const tools = Object.entries(scan.tool_runs?.tools || {})
  const finished = FINISHED.includes(scan.status)
  const showSummary = finished && countFindings(scan) > 0

  return (
    <>
      <section className="page-head">
        <div className="stack">
          <h1>Scan #{scan.id}</h1>
          <div className="meta">
            <p>Project: <Link to={`/projects/${scan.project}`}>{scan.project_name}</Link></p>
            <p>Level: {scan.level === 'advanced' ? 'Advanced' : 'Basic'}</p>
            <p>Started: {formatTime(scan.started_at, 'Not started yet')}</p>
            <p>Finished: {formatTime(scan.finished_at, 'Not finished yet')}</p>
          </div>
        </div>
        <p className="actions">
          <Link className="btn" to={`/projects/${scan.project}`}>Back to project</Link>{' '}
          <Link className="btn" to="/dashboard">Back to dashboard</Link>
        </p>
      </section>

      <section className="scan-status" aria-labelledby="scan-status-title">
        <div className="card stack scan-status-card">
          <h2 id="scan-status-title" className="scan-status-title">
            <Logo status={scan.status} size={28} />
            Status: {STATUS_LABELS[scan.status] || scan.status}
          </h2>

          {IN_PROGRESS.includes(scan.status) && (
            <div className="scan-progress" role="status">
              <progress className="sr-only" aria-label="Scan in progress" />
              <p>{scan.status === 'queued' ? 'Queued: waiting for a worker...' : 'Running: the scan tools are checking your code...'}</p>
            </div>
          )}

          {scan.status === 'partial' && (
            <div className="warning" role="alert">
              <p><strong>This scan only partly completed.</strong> Some tools failed or stopped early, so results may be missing.</p>
              {scan.error && <p className="mono">{scan.error}</p>}
            </div>
          )}

          {scan.status === 'failed' && (
            <div className="error-box" role="alert">
              <p className="error"><strong>The scan failed.</strong> {scan.error}</p>
            </div>
          )}
        </div>

        {finished && (
          <div className="card scan-score">
            <ScoreRing score={scan.score} />
            <div className="stack">
              <p>Security score: <strong>{scan.score != null ? `${scan.score}/100` : 'Not available'}</strong></p>
              <p>
                <button className="btn btn-p" type="button" onClick={handleDownload} disabled={downloading}>
                  {downloading ? 'Preparing report...' : 'Download report'}
                </button>
              </p>
              <ErrorList errors={downloadError} />
            </div>
          </div>
        )}
      </section>

      {showSummary && (
        <section className="card stack" aria-labelledby="scan-ai-title">
          <div className="ai-head">
            <svg className="ai-icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" aria-hidden="true"><path d="M12 3l1.8 4.2L18 9l-4.2 1.8L12 15l-1.8-4.2L6 9l4.2-1.8z" /><path d="M18.5 15l.8 1.7 1.7.8-1.7.8-.8 1.7-.8-1.7-1.7-.8 1.7-.8z" /></svg>
            <h2 id="scan-ai-title">AI overview</h2>
            <span className="badge sev-info">AI-generated · check before acting</span>
          </div>
          {scan.ai_summary ? (
            <AiText text={scan.ai_summary} />
          ) : aiTimedOut ? (
            <p className="muted">AI summary unavailable.</p>
          ) : (
            <p role="status">Preparing the AI overview…</p>
          )}
        </section>
      )}

      <section className="stack" aria-labelledby="scan-tools-title">
        <h2 id="scan-tools-title">Tools</h2>
        {tools.length === 0 ? <p className="card empty">Tool results will appear when the scan finishes.</p> : (
          <div className="table-wrap">
            <table className="t">
              <thead>
                <tr><th scope="col">Tool</th><th scope="col">Status</th><th scope="col">Details</th></tr>
              </thead>
              <tbody>
                {tools.map(([tool, run]) => (
                  <tr key={tool}>
                    <td>{toolName(tool)}</td>
                    <td><StatusBadge status={run.status}>{STATUS_LABELS[run.status] || run.status}</StatusBadge></td>
                    <td className="muted">{toolDetail(run)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section id="scan-findings" className="stack" aria-labelledby="scan-findings-title">
        <h2 id="scan-findings-title">Findings</h2>
        {finished ? <ScanFindings scanId={scan.id} /> : <p className="card empty">Findings will appear when the scan completes.</p>}
      </section>
    </>
  )
}

export default ScanDetails
