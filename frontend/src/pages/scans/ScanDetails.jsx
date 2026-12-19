import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router'
import { downloadScanReport, fetchOneScan, toolName } from '../../services/ScanServices'
import ErrorList from '../../components/ErrorList'
import ScanFindings from '../../components/ScanFindings'

const POLL_MS = 3000
const IN_PROGRESS = ['queued', 'running']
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

function ScanDetails() {
  const { scanId } = useParams()
  const [scan, setScan] = useState(null)
  const [loading, setLoading] = useState(true)
  const [errors, setErrors] = useState(null)
  const [reload, setReload] = useState(0)
  const [downloading, setDownloading] = useState(false)
  const [downloadError, setDownloadError] = useState(null)

  useEffect(() => {
    let active = true
    let timer = null
    setLoading(true)
    setErrors(null)
    setScan(null)

    async function poll() {
      try {
        const data = await fetchOneScan(scanId)
        if (!active) return
        setScan(data)
        if (IN_PROGRESS.includes(data.status)) timer = setTimeout(poll, POLL_MS)
      } catch (error) {
        if (active) setErrors(error.response?.status === 404 ? 'Scan not found.' : 'Unable to load the scan. Please try again.')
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
      <section>
        <h1>Scan</h1>
        <ErrorList errors={errors} />
        <button type="button" onClick={() => setReload(reload + 1)}>Try again</button>{' '}
        <Link to="/dashboard">Back to dashboard</Link>
      </section>
    )
  }

  const tools = Object.entries(scan.tool_runs?.tools || {})
  const finished = ['completed', 'partial'].includes(scan.status)

  return (
    <>
      <section>
        <h1>Scan #{scan.id}</h1>
        <p>Project: <Link to={`/projects/${scan.project}`}>{scan.project_name}</Link></p>
        <p>Level: {scan.level === 'advanced' ? 'Advanced' : 'Basic'}</p>
        <p>Started: {formatTime(scan.started_at, 'Not started yet')}</p>
        <p>Finished: {formatTime(scan.finished_at, 'Not finished yet')}</p>
        <p>
          <Link to={`/projects/${scan.project}`}>Back to project</Link>{' '}
          <Link to="/dashboard">Back to dashboard</Link>
        </p>
      </section>

      <section aria-labelledby="scan-status-title">
        <h2 id="scan-status-title">Status: {STATUS_LABELS[scan.status] || scan.status}</h2>

        {IN_PROGRESS.includes(scan.status) && (
          <div role="status">
            <progress aria-label="Scan in progress" />
            <p>{scan.status === 'queued' ? 'Queued: waiting for a worker...' : 'Running: the scan tools are checking your code...'}</p>
          </div>
        )}

        {scan.status === 'partial' && (
          <div className="warning" role="alert">
            <p><strong>This scan only partly completed.</strong> Some tools failed or stopped early, so results may be missing.</p>
            {scan.error && <p>{scan.error}</p>}
          </div>
        )}

        {scan.status === 'failed' && (
          <div role="alert">
            <p className="error"><strong>The scan failed.</strong> {scan.error}</p>
          </div>
        )}

        {finished && (
          <>
            <p>Security score: <strong>{scan.score != null ? `${scan.score}/100` : 'Not available'}</strong></p>
            <button type="button" onClick={handleDownload} disabled={downloading}>
              {downloading ? 'Preparing report...' : 'Download report'}
            </button>
            <ErrorList errors={downloadError} />
          </>
        )}
      </section>

      <section aria-labelledby="scan-tools-title">
        <h2 id="scan-tools-title">Tools</h2>
        {tools.length === 0 ? <p>Tool results will appear when the scan finishes.</p> : (
          <table>
            <thead>
              <tr><th scope="col">Tool</th><th scope="col">Status</th><th scope="col">Details</th></tr>
            </thead>
            <tbody>
              {tools.map(([tool, run]) => (
                <tr key={tool}>
                  <td>{toolName(tool)}</td>
                  <td>{STATUS_LABELS[run.status] || run.status}</td>
                  <td>{toolDetail(run)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section id="scan-findings" aria-labelledby="scan-findings-title">
        <h2 id="scan-findings-title">Findings</h2>
        {finished ? <ScanFindings scanId={scan.id} /> : <p>Findings will appear when the scan completes.</p>}
      </section>
    </>
  )
}

export default ScanDetails
