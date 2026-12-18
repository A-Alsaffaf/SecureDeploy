import api from './api'

const TOOL_NAMES = { semgrep: 'Semgrep', trufflehog: 'TruffleHog', trivy: 'Trivy', clamav: 'ClamAV' }

function toolName(tool) {
    return TOOL_NAMES[tool] || tool
}

async function fetchAllScans() {
    const response = await api.get('/scans/')
    return response.data
}

async function fetchProjectScans(projectId) {
    const response = await api.get('/scans/', { params: { project: projectId } })
    return response.data
}

async function fetchOneScan(scanId) {
    const response = await api.get(`/scans/${scanId}/`)
    return response.data
}

async function createScan(projectId, level) {
    const response = await api.post('/scans/', { project: projectId, level })
    return response.data
}

async function fetchScanLevels() {
    const response = await api.get('/scan-levels/')
    return response.data
}

async function downloadScanReport(scanId) {
    // The download route needs a Report row, so create it first (the POST returns the existing one if there is one).
    await api.post(`/scans/${scanId}/report/`)
    const response = await api.get(`/scans/${scanId}/report/download/`, { responseType: 'blob' })
    const url = URL.createObjectURL(response.data)
    const link = document.createElement('a')
    link.href = url
    link.download = `scan-${scanId}-report.pdf`
    document.body.appendChild(link)
    link.click()
    link.remove()
    URL.revokeObjectURL(url)
}

export {
    fetchAllScans,
    fetchProjectScans,
    fetchOneScan,
    createScan,
    fetchScanLevels,
    downloadScanReport,
    toolName,
}
