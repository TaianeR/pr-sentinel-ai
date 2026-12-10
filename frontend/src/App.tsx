
import { useState } from 'react'
import './App.css'

type AnalysisStatus = 'idle' | 'loading' | 'success' | 'error'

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

function App() {
  const [code, setCode] = useState('')
  const [filename, setFilename] = useState('example.py')
  const [status, setStatus] = useState<AnalysisStatus>('idle')
  const [result, setResult] = useState<AnalysisResponse | null>(null)
  const [errorMessage, setErrorMessage] = useState('')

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

  const getSeverityClass = (severity: string) => {
    return `severity-${severity.toLowerCase()}`
  }

  const getRiskClass = (level: string) => {
    return `risk-${level.toLowerCase()}`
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
                  'Awaiting first analysis'
                )}
              </span>
            </article>

            <article className="metric-card">
              <span className="metric-label">TOTAL FINDINGS</span>
              <div className="metric-value">
                {result ? result.risk.total_findings : '-'}
              </div>
              <span className="metric-note">
                Security issues detected
              </span>
            </article>

            <article className="metric-card">
              <span className="metric-label">FILES ANALYZED</span>
              <div className="metric-value">
                {result ? 1 : 0}
              </div>
              <span className="metric-note">
                {result ? result.filename : 'No files analyzed yet'}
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
                  : 'Provider status pending'}
              </span>
            </article>
          </div>

          {result && (
            <section className="analysis-panel results-panel">
              <div className="panel-heading">
                <div>
                  <span className="eyebrow">ANALYSIS RESULTS</span>
                  <h2>Risk Assessment</h2>
                  <p>
                    Results returned by the PR Sentinel security engine.
                  </p>
                </div>

                <span className={getRiskClass(result.risk.level)}>
                  {result.risk.level.toUpperCase()}
                </span>
              </div>

              <div className="risk-breakdown">
                <h3>Severity Breakdown</h3>

                <div className="breakdown-grid">
                  {(
                    Object.entries(result.risk.breakdown) as [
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
                Analysis runs locally through your FastAPI backend.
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
              <div className="feedback error">
                <strong>Analysis failed.</strong>
                <p>{errorMessage}</p>
                <span>
                  Check whether the FastAPI backend is running and try again.
                </span>
              </div>
            )}
          </section>

          {result && (
            <>
              <section className="info-panel findings-panel" id="findings">
                <div className="small-panel-heading">
                  <h3>Detected Vulnerabilities</h3>
                  <span>{result.findings.length} FINDINGS</span>
                </div>

                {result.findings.length === 0 ? (
                  <div className="empty-state">
                    <div className="empty-icon">✓</div>
                    <strong>No vulnerabilities detected</strong>
                    <p>
                      The security engine did not identify any issues in this
                      file.
                    </p>
                  </div>
                ) : (
                  <div className="findings-list">
                    {result.findings.map((finding, index) => (
                      <article
                        className="finding-card"
                        key={`${finding.rule_id}-${finding.file}-${finding.line}-${index}`}
                      >
                        <div className="finding-header">
                          <div>
                            <span className="finding-rule">
                              {finding.rule_id}
                            </span>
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
                            Confidence:{' '}
                            {Math.round(finding.confidence * 100)}%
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
                )}
              </section>

              <section className="info-panel ai-panel">
                <div className="small-panel-heading">
                  <h3>AI Security Review</h3>
                  <span>
                    {result.ai_review?.provider?.toUpperCase() || 'AI REVIEW'}
                  </span>
                </div>

                {result.ai_review?.status === 'success' ? (
                  <div className="ai-review-content">
                    <div className="ai-summary">
                      <strong>AI Summary</strong>
                      <p>{result.ai_review.summary}</p>
                    </div>

                    {result.ai_review.explanations.length > 0 && (
                      <div className="ai-explanations">
                        <h4>Detailed Explanations</h4>

                        {result.ai_review.explanations.map(
                          (explanation, index) => (
                            <article
                              className="ai-explanation"
                              key={`${explanation.rule_id}-${explanation.line}-${index}`}
                            >
                              <div className="finding-header">
                                <strong>{explanation.rule_id}</strong>
                                <span
                                  className={getSeverityClass(
                                    explanation.severity,
                                  )}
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
                          ),
                        )}
                      </div>
                    )}

                    {result.ai_review.recommendations.length > 0 && (
                      <div className="ai-recommendations">
                        <h4>Recommended Actions</h4>
                        <ul>
                          {result.ai_review.recommendations.map(
                            (recommendation, index) => (
                              <li key={index}>{recommendation}</li>
                            ),
                          )}
                        </ul>
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="empty-state">
                    <strong>AI review unavailable</strong>
                    <p>
                      The deterministic security analysis is still available.
                      Check the AI provider configuration for more details.
                    </p>
                  </div>
                )}
              </section>
            </>
          )}

          {!result && (
            <section className="bottom-grid">
              <article className="info-panel" id="findings">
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
              </article>

              <article className="info-panel" id="github">
                <div className="small-panel-heading">
                  <h3>GitHub Integration</h3>
                  <span>READ ONLY</span>
                </div>

                <div className="github-content">
                  <div className="github-icon">G</div>
                  <strong>Pull Request Analysis</strong>
                  <p>
                    Inspect Python changes in a GitHub pull request using the
                    security engine.
                  </p>
                  <span className="coming-soon">
                    INTERFACE IN DEVELOPMENT
                  </span>
                </div>
              </article>
            </section>
          )}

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
