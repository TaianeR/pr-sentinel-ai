
import { useState } from 'react'
import './App.css'

type AnalysisStatus = 'idle' | 'loading' | 'success' | 'error'

type GitHubAnalysisStatus = 'complete' | 'partial'

interface Finding {
  rule_id: string
  title: string
  severity: string
  recommendation: string
  confidence: number
  file: string
  line: number
  evidence: string
  code_snippet: string
  file_id?: string
}

interface RiskBreakdown {
  critical: number
  high: number
  medium: number
  low: number
  info: number
}

interface Risk {
  score: number
  level: string
  total_findings: number
  breakdown: RiskBreakdown
}

interface AIExplanation {
  rule_id: string
  title: string
  severity: string
  line: number
  explanation: string
  recommendation: string
  file_id: string | null
}

interface AIReview {
  summary: string
  explanations: AIExplanation[]
  recommendations: string[]
  provider: string
  status: string
}

interface AnalysisResponse {
  filename: string
  findings: Finding[]
  risk: Risk
  ai_review: AIReview | null
}

interface GitHubFileResult {
  file_id: string
  filename: string
  findings: Finding[]
}

interface GitHubAnalysis {
  files_analyzed: number
  files: GitHubFileResult[]
  findings: Finding[]
  risk: Risk
  ai_review: AIReview | null
}

interface GitHubPullRequest {
  owner: string
  repository: string
  number: number
  title: string
  url: string
  head_sha: string
  source_repository: string
}

interface GitHubSkippedFile {
  filename: string
  reason: string
}

interface GitHubFilesSummary {
  analyzed: number
  skipped_non_python: number
  skipped_removed: number
  skipped_oversized: number
  skipped_files: GitHubSkippedFile[]
}

interface GitHubResponse {
  pull_request: GitHubPullRequest
  analysis_status: GitHubAnalysisStatus
  files: GitHubFilesSummary
  analysis: GitHubAnalysis
}

function getSeverityClass(severity: string) {
  return `severity-${severity.toLowerCase()}`
}

function getRiskClass(level: string) {
  return `risk-${level.toLowerCase()}`
}

function getSkippedFileReason(reason: string) {
  switch (reason) {
    case 'file_too_large':
      return 'File exceeds the maximum supported size.'

    default:
      return reason.replaceAll('_', ' ')
  }
}

function ErrorFeedback({ message }: { message: string }) {
  return (
    <div className="feedback error">
      <strong>Request failed.</strong>
      <p>{message}</p>
      <span>
        Check the backend configuration and try again.
      </span>
    </div>
  )
}

function RiskBreakdownView({ risk }: { risk: Risk }) {
  return (
    <div className="risk-breakdown">
      <h3>Severity Breakdown</h3>

      <div className="breakdown-grid">
        {(
          Object.entries(risk.breakdown) as [
            keyof RiskBreakdown,
            number,
          ][]
        ).map(([severity, count]) => (
          <div className="breakdown-item" key={severity}>
            <span className={getSeverityClass(severity)}>
              {severity.toUpperCase()}
            </span>
            <strong>{count}</strong>
          </div>
        ))}
      </div>
    </div>
  )
}

function FindingsList({ findings }: { findings: Finding[] }) {
  if (findings.length === 0) {
    return (
      <div className="empty-state">
        <div className="empty-icon">✓</div>
        <strong>No vulnerabilities detected</strong>
        <p>
          The security engine did not identify any issues in the analyzed
          code.
        </p>
      </div>
    )
  }

  return (
    <div className="findings-list">
      {findings.map((finding, index) => (
        <article
          className="finding-card"
          key={`${finding.rule_id}-${finding.file}-${finding.line}-${index}`}
        >
          <div className="finding-header">
            <div>
              <span className="finding-rule">{finding.rule_id}</span>
              <h4>{finding.title}</h4>
            </div>

            <span className={getSeverityClass(finding.severity)}>
              {finding.severity.toUpperCase()}
            </span>
          </div>

          <div className="finding-metadata">
            <span>File: {finding.file}</span>
            <span>Line: {finding.line}</span>
            <span>
              Confidence: {Math.round(finding.confidence * 100)}%
            </span>
          </div>

          <div className="finding-evidence">
            <strong>Evidence</strong>
            <p>{finding.evidence}</p>
            <code>{finding.code_snippet}</code>
          </div>

          <div className="finding-recommendation">
            <strong>Recommendation</strong>
            <p>{finding.recommendation}</p>
          </div>
        </article>
      ))}
    </div>
  )
}

function AIReviewView({ review }: { review: AIReview | null }) {
  return (
    <section className="info-panel ai-panel">
      <div className="small-panel-heading">
        <h3>AI Security Review</h3>
        <span>{review?.provider?.toUpperCase() || 'AI REVIEW'}</span>
      </div>

      {review?.status === 'success' ? (
        <div className="ai-review-content">
          <div className="ai-summary">
            <strong>AI Summary</strong>
            <p>{review.summary}</p>
          </div>

          {review.explanations.length > 0 && (
            <div className="ai-explanations">
              <h4>Detailed Explanations</h4>

              {review.explanations.map((explanation, index) => (
                <article
                  className="ai-explanation"
                  key={`${explanation.rule_id}-${explanation.line}-${index}`}
                >
                  <div className="finding-header">
                    <strong>{explanation.rule_id}</strong>
                    <span
                      className={getSeverityClass(explanation.severity)}
                    >
                      {explanation.severity.toUpperCase()}
                    </span>
                  </div>

                  <h4>{explanation.title}</h4>
                  <p>{explanation.explanation}</p>

                  <div className="finding-recommendation">
                    <strong>AI Recommendation</strong>
                    <p>{explanation.recommendation}</p>
                  </div>
                </article>
              ))}
            </div>
          )}

          {review.recommendations.length > 0 && (
            <div className="ai-recommendations">
              <h4>Recommended Actions</h4>
              <ul>
                {review.recommendations.map((recommendation, index) => (
                  <li key={index}>{recommendation}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      ) : (
        <div className="empty-state">
          <strong>AI review unavailable</strong>
          <p>
            Deterministic security results are still available. Check the
            AI provider configuration for more details.
          </p>
        </div>
      )}
    </section>
  )
}

function GitHubPartialAnalysisNotice({
  files,
}: {
  files: GitHubFilesSummary
}) {
  if (files.skipped_files.length === 0) {
    return null
  }

  return (
    <div className="feedback error github-partial-warning">
      <strong>Partial analysis: some Python files were not analyzed.</strong>

      <p>
        The security results cover only the files that were successfully
        analyzed. Review the skipped files before considering this Pull
        Request fully assessed.
      </p>

      <div className="github-skipped-files">
        <strong>Files skipped:</strong>

        <ul>
          {files.skipped_files.map((file) => (
            <li key={`${file.filename}-${file.reason}`}>
              <code>{file.filename}</code>
              <span>{getSkippedFileReason(file.reason)}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  )
}

function App() {
  // Manual code analysis
  const [code, setCode] = useState('')
  const [filename, setFilename] = useState('example.py')
  const [status, setStatus] = useState<AnalysisStatus>('idle')
  const [result, setResult] = useState<AnalysisResponse | null>(null)
  const [errorMessage, setErrorMessage] = useState('')

  // GitHub Pull Request analysis
  const [githubOwner, setGithubOwner] = useState('')
  const [githubRepo, setGithubRepo] = useState('')
  const [githubPullNumber, setGithubPullNumber] = useState('')
  const [githubStatus, setGithubStatus] = useState<AnalysisStatus>('idle')
  const [githubResult, setGithubResult] = useState<GitHubResponse | null>(
    null,
  )
  const [githubError, setGithubError] = useState('')

  const handleAnalyze = async () => {
    if (!code.trim()) return

    setStatus('loading')
    setErrorMessage('')

    try {
      const response = await fetch('/api/v1/analyze', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          source_code: code,
          filename: filename.trim() || 'unknown.py',
        }),
      })

      if (!response.ok) {
        const errorText = await response.text()
        throw new Error(
          `API error ${response.status}: ${errorText || response.statusText}`,
        )
      }

      const data = (await response.json()) as AnalysisResponse

      setResult(data)
      setStatus('success')
    } catch (error) {
      console.error('Analysis request failed:', error)

      setErrorMessage(
        error instanceof Error
          ? error.message
          : 'An unexpected error occurred.',
      )

      setStatus('error')
    }
  }

  const handleGitHubAnalyze = async () => {
    setGithubResult(null)
    setGithubError('')

    const owner = githubOwner.trim()
    const repo = githubRepo.trim()
    const pullNumber = Number(githubPullNumber)

    if (!owner || !repo || !githubPullNumber.trim()) {
      setGithubError('Fill in the owner, repository and Pull Request number.')
      setGithubStatus('error')
      return
    }

    if (!Number.isSafeInteger(pullNumber) || pullNumber <= 0) {
      setGithubError('Enter a valid positive Pull Request number.')
      setGithubStatus('error')
      return
    }

    setGithubStatus('loading')

    try {
      const response = await fetch('/api/v1/github/pull-request', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          owner,
          repo,
          pull_number: pullNumber,
        }),
      })

      if (!response.ok) {
        let message = `GitHub API request failed (${response.status}).`

        try {
          const errorData = await response.json()
          if (typeof errorData.detail === 'string') {
            message = errorData.detail
          } else if (errorData.detail) {
            message = JSON.stringify(errorData.detail)
          }
        } catch {
          // Keep the generic HTTP error message.
        }

        throw new Error(message)
      }

      const data = (await response.json()) as GitHubResponse

      setGithubResult(data)
      setGithubStatus('success')
    } catch (error) {
      console.error('GitHub analysis failed:', error)

      setGithubError(
        error instanceof Error
          ? error.message
          : 'An unexpected error occurred.',
      )

      setGithubStatus('error')
    }
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">P</div>
          <div>
            <strong>PR SENTINEL</strong>
            <span>AI SECURITY PLATFORM</span>
          </div>
        </div>

        <div className="sidebar-label">WORKSPACE</div>

        <nav className="navigation">
          <a className="nav-item active" href="#overview">
            Overview
          </a>
          <a className="nav-item" href="#analysis">
            Code Analysis
          </a>
          <a className="nav-item" href="#github">
            GitHub Pull Requests
          </a>
          <a className="nav-item" href="#findings">
            Findings
          </a>
        </nav>

        <div className="sidebar-bottom">
          <div className="system-card">
            <span className="status-dot" />
            <div>
              <strong>Security engine</strong>
              <span>Ready to analyze</span>
            </div>
          </div>
          <span className="version">PR SENTINEL AI - MVP</span>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div>
            <span className="breadcrumb">Workspace /</span>
            <strong>Security Overview</strong>
          </div>

          <div className="topbar-right">
            <span className="environment">
              <span className="status-dot" />
              LOCAL ENVIRONMENT
            </span>
            <div className="avatar">TS</div>
          </div>
        </header>

        <section className="page-content" id="overview">
          <div className="page-heading">
            <div>
              <span className="eyebrow">APPLICATION SECURITY</span>
              <h1>Security Overview</h1>
              <p>
                Analyze code, identify vulnerabilities and understand
                security risks.
              </p>
            </div>

            <span className="live-badge">
              <span className="status-dot" />
              ENGINE READY
            </span>
          </div>

          <div className="metrics-grid">
            <article className="metric-card">
              <span className="metric-label">RISK SCORE</span>
              <div className="metric-value">
                {result ? result.risk.score : '-'}
                <span className="metric-unit">/100</span>
              </div>
              <span className="metric-note">
                {result ? (
                  <span className={getRiskClass(result.risk.level)}>
                    {result.risk.level.toUpperCase()} RISK
                  </span>
                ) : (
                  'Awaiting manual analysis'
                )}
              </span>
            </article>

            <article className="metric-card">
              <span className="metric-label">TOTAL FINDINGS</span>
              <div className="metric-value">
                {result ? result.risk.total_findings : '-'}
              </div>
              <span className="metric-note">
                Manual code analysis
              </span>
            </article>

            <article className="metric-card">
              <span className="metric-label">FILES ANALYZED</span>
              <div className="metric-value">
                {result ? 1 : 0}
              </div>
              <span className="metric-note">
                {result ? result.filename : 'No manual files analyzed'}
              </span>
            </article>

            <article className="metric-card">
              <span className="metric-label">AI REVIEW</span>
              <div className="metric-value metric-ai">
                {result?.ai_review?.status === 'success'
                  ? 'SUCCESS'
                  : result
                    ? 'UNAVAILABLE'
                    : 'READY'}
              </div>
              <span className="metric-note">
                {result?.ai_review?.provider
                  ? `Provider: ${result.ai_review.provider}`
                  : 'Manual analysis provider'}
              </span>
            </article>
          </div>

          {result && (
            <section className="analysis-panel results-panel">
              <div className="panel-heading">
                <div>
                  <span className="eyebrow">MANUAL ANALYSIS RESULTS</span>
                  <h2>Risk Assessment</h2>
                  <p>
                    Results returned by the PR Sentinel security engine.
                  </p>
                </div>

                <span className={getRiskClass(result.risk.level)}>
                  {result.risk.level.toUpperCase()}
                </span>
              </div>

              <RiskBreakdownView risk={result.risk} />
            </section>
          )}

          <section className="analysis-panel" id="analysis">
            <div className="panel-heading">
              <div>
                <span className="eyebrow">STATIC ANALYSIS ENGINE</span>
                <h2>Analyze Python Code</h2>
                <p>
                  Submit source code to detect potential security
                  vulnerabilities.
                </p>
              </div>

              <span className="language-tag">PYTHON</span>
            </div>

            <div className="input-row">
              <label htmlFor="filename">FILE NAME</label>
              <input
                id="filename"
                value={filename}
                onChange={(event) => setFilename(event.target.value)}
                placeholder="example.py"
              />
            </div>

            <label className="code-label" htmlFor="source-code">
              SOURCE CODE
            </label>

            <textarea
              id="source-code"
              value={code}
              onChange={(event) => setCode(event.target.value)}
              placeholder={
                '# Paste your Python code here...\n\nuser_input = input("Enter expression: ")\nresult = eval(user_input)'
              }
              spellCheck={false}
            />

            <div className="editor-footer">
              <span>Python - UTF-8</span>
              <span>{code.length.toLocaleString()} characters</span>
            </div>

            <div className="action-row">
              <span className="helper-text">
                Analysis runs through your FastAPI backend.
              </span>

              <button
                className="analyze-button"
                onClick={handleAnalyze}
                disabled={!code.trim() || status === 'loading'}
              >
                {status === 'loading'
                  ? 'Analyzing...'
                  : 'Run Security Analysis ->'}
              </button>
            </div>

            {status === 'success' && (
              <div className="feedback success">
                Analysis completed successfully. Results are displayed below.
              </div>
            )}

            {status === 'error' && (
              <ErrorFeedback message={errorMessage} />
            )}
          </section>

          {result && (
            <>
              <section className="info-panel findings-panel" id="findings">
                <div className="small-panel-heading">
                  <h3>Detected Vulnerabilities</h3>
                  <span>{result.findings.length} FINDINGS</span>
                </div>

                <FindingsList findings={result.findings} />
              </section>

              <AIReviewView review={result.ai_review} />
            </>
          )}

          {!result && (
            <section className="info-panel" id="findings">
              <div className="small-panel-heading">
                <h3>Recent Findings</h3>
                <span>LIVE ANALYSIS</span>
              </div>

              <div className="empty-state">
                <div className="empty-icon">!</div>
                <strong>No findings yet</strong>
                <p>
                  Run your first analysis to see detected vulnerabilities
                  here.
                </p>
              </div>
            </section>
          )}

          <section className="analysis-panel github-panel" id="github">
            <div className="panel-heading">
              <div>
                <span className="eyebrow">GITHUB INTEGRATION</span>
                <h2>Pull Request Security Analysis</h2>
                <p>
                  Analyze Python files from a GitHub Pull Request using
                  the PR Sentinel security engine.
                </p>
              </div>

              <span className="language-tag">READ ONLY</span>
            </div>

            <div className="github-form">
              <div className="github-input-grid">
                <div className="github-field">
                  <label htmlFor="github-owner">OWNER</label>
                  <input
                    id="github-owner"
                    value={githubOwner}
                    onChange={(event) => setGithubOwner(event.target.value)}
                    placeholder="e.g. TaianeR"
                    autoComplete="off"
                  />
                </div>

                <div className="github-field">
                  <label htmlFor="github-repo">REPOSITORY</label>
                  <input
                    id="github-repo"
                    value={githubRepo}
                    onChange={(event) => setGithubRepo(event.target.value)}
                    placeholder="e.g. pr-sentinel-ai"
                    autoComplete="off"
                  />
                </div>

                <div className="github-field">
                  <label htmlFor="github-pr-number">PULL REQUEST NUMBER</label>
                  <input
                    id="github-pr-number"
                    type="number"
                    min="1"
                    step="1"
                    value={githubPullNumber}
                    onChange={(event) =>
                      setGithubPullNumber(event.target.value)
                    }
                    placeholder="e.g. 12"
                  />
                </div>
              </div>

              <div className="action-row">
                <span className="helper-text">
                  The integration only reads repository data. It does not
                  modify your GitHub repository.
                </span>

                <button
                  className="analyze-button"
                  onClick={handleGitHubAnalyze}
                  disabled={githubStatus === 'loading'}
                >
                  {githubStatus === 'loading'
                    ? 'Analyzing Pull Request...'
                    : 'Analyze GitHub Pull Request ->'}
                </button>
              </div>

              {githubStatus === 'loading' && (
                <div className="feedback success">
                  Fetching Pull Request files and running security analysis.
                  This may take a moment.
                </div>
              )}

              {githubStatus === 'error' && (
                <ErrorFeedback message={githubError} />
              )}

              {githubStatus === 'success' && githubResult && (
                <div
                  className={`feedback ${
                    githubResult.analysis_status === 'partial'
                      ? 'error'
                      : 'success'
                  }`}
                >
                  {githubResult.analysis_status === 'partial' ? (
                    <>
                      <strong>Partial analysis completed.</strong>
                      <p>
                        Some Python files were skipped. Review the skipped
                        file list below before considering this Pull Request
                        fully analyzed.
                      </p>
                    </>
                  ) : (
                    <>
                      <strong>Complete analysis.</strong>
                      <p>
                        GitHub Pull Request analysis completed successfully.
                      </p>
                    </>
                  )}
                </div>
              )}
            </div>

            {githubResult && (
              <div className="github-results">
                <div className="github-result-heading">
                  <div>
                    <span className="eyebrow">PULL REQUEST RESULTS</span>
                    <h3>
                      {githubResult.pull_request.title}
                    </h3>
                    <p>
                      {githubResult.pull_request.owner}/
                      {githubResult.pull_request.repository}
                      {' '}#{githubResult.pull_request.number}
                    </p>
                  </div>

                  <a
                    className="github-link"
                    href={githubResult.pull_request.url}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    Open on GitHub →
                  </a>
                </div>

                {githubResult.analysis_status === 'partial' && (
                  <GitHubPartialAnalysisNotice
                    files={githubResult.files}
                  />
                )}

                <div className="github-stats-grid">
                  <article className="github-stat">
                    <span>RISK SCORE</span>
                    <strong>
                      {githubResult.analysis.risk.score}/100
                    </strong>
                    <small
                      className={getRiskClass(
                        githubResult.analysis.risk.level,
                      )}
                    >
                      {githubResult.analysis.risk.level.toUpperCase()} RISK
                    </small>
                  </article>

                  <article className="github-stat">
                    <span>FINDINGS</span>
                    <strong>
                      {githubResult.analysis.risk.total_findings}
                    </strong>
                    <small>Security issues detected</small>
                  </article>

                  <article className="github-stat">
                    <span>FILES ANALYZED</span>
                    <strong>{githubResult.files.analyzed}</strong>
                    <small>Python files</small>
                  </article>

                  <article className="github-stat">
                    <span>AI REVIEW</span>
                    <strong className="github-ai-status">
                      {githubResult.analysis.ai_review?.status === 'success'
                        ? 'SUCCESS'
                        : 'UNAVAILABLE'}
                    </strong>
                    <small>
                      {githubResult.analysis.ai_review?.provider || 'Provider'}
                    </small>
                  </article>
                </div>

                <div className="github-file-summary">
                  <span>
                    {githubResult.files.analyzed} Python files analyzed
                  </span>
                  <span>
                    {githubResult.files.skipped_non_python} non-Python files
                    skipped
                  </span>
                  <span>
                    {githubResult.files.skipped_removed} removed files
                    skipped
                  </span>
                  <span>
                    {githubResult.files.skipped_oversized} oversized Python
                    files skipped
                  </span>
                </div>

                <RiskBreakdownView risk={githubResult.analysis.risk} />

                <section className="github-findings">
                  <div className="small-panel-heading">
                    <h3>Pull Request Findings</h3>
                    <span>
                      {githubResult.analysis.findings.length} FINDINGS
                    </span>
                  </div>

                  <FindingsList
                    findings={githubResult.analysis.findings}
                  />
                </section>

                <AIReviewView
                  review={githubResult.analysis.ai_review}
                />

                <div className="github-commit">
                  <span>ANALYZED COMMIT</span>
                  <code>{githubResult.pull_request.head_sha}</code>
                  <span>
                    Source: {githubResult.pull_request.source_repository}
                  </span>
                </div>
              </div>
            )}
          </section>

          <footer className="page-footer">
            <span>
              PR Sentinel AI - Security through intelligent code analysis
            </span>
            <span>DEVELOPMENT BUILD</span>
          </footer>
        </section>
      </main>
    </div>
  )
}

export default App
