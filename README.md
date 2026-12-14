# PR Sentinel AI

**AI-assisted security analysis for Python code and GitHub Pull Requests, combining deterministic static analysis, heuristic risk scoring, and validated AI explanations.**

PR Sentinel AI is a security analysis platform that identifies potentially risky Python code patterns, evaluates findings through a deterministic risk engine, and provides contextual explanations using an optional AI provider.

The platform combines a Python AST-based analyzer, a heuristic risk engine, an AI review layer, a FastAPI backend, and a React frontend.

**Security findings and risk classifications are generated independently of AI.** The AI layer explains existing findings but cannot create, remove, or reclassify them or modify the deterministic risk assessment.

> **Project status:** Functional full-stack project with Python static analysis, batch processing, GitHub Pull Request integration, SARIF 2.1.0 export, optional Groq explanations, and a React interface.

## Key Features

- **Python static analysis:** Detects potentially dangerous code patterns using the Abstract Syntax Tree (AST).
- **Deterministic risk assessment:** Calculates a transparent heuristic risk score based on finding severity and confidence.
- **AI-assisted explanations:** Uses Groq to provide structured explanations and recommendations.
- **AI response validation:** Validates AI-generated explanations against the original deterministic findings.
- **Graceful degradation:** Static analysis remains available when the AI provider fails.
- **Batch analysis:** Analyzes multiple Python files in one request.
- **GitHub Pull Request analysis:** Retrieves and analyzes Python files from a Pull Request through the GitHub REST API.
- **Fork support:** Supports Pull Requests originating from fork repositories.
- **Partial analysis reporting:** Identifies oversized files that cannot be analyzed and explicitly reports incomplete coverage.
- **SARIF 2.1.0 export:** Generates standardized security analysis reports for individual files, batch analysis, and GitHub Pull Requests.
- **SARIF artifact inventory:** Lists analyzed Python files and oversized Python files skipped due to size limits in GitHub Pull Request reports.
- **Secret redaction:** Sanitizes string literals and comments in displayed code snippets.
- **Input validation:** Validates request data, repository metadata, file paths, and external API responses.
- **React frontend:** Provides an interface for code analysis and GitHub Pull Request analysis.

## Architecture

```mermaid
flowchart TD
    A[Python Source Code] --> B[React Frontend]
    P[GitHub Pull Request] --> B

    B --> API[FastAPI Backend]
    API --> GH[GitHub Client]
    GH --> PR[Pull Request Service]
    PR --> AS[Analysis Service]

    API --> AS
    AS --> AST[Python AST Analyzer]
    AST --> F[Security Findings]

    F --> R[Risk Engine]
    F --> G[AI Input Guard]
    R --> AS

    G --> AI[AI Provider]
    AI --> GR[Groq]
    AI --> MK[Mock Provider]

    GR --> V[AI Review Validator]
    MK --> V

    V --> AS
    AS --> OUT[Structured Analysis Response]

    OUT --> B
    OUT --> SARIF[SARIF Exporter]
```

The architecture separates deterministic security analysis from AI-generated explanations.

The GitHub integration retrieves Pull Request metadata and Python file contents at the Pull Request's head commit. Retrieved files are processed by the same analysis service used for individual and batch analysis.

The SARIF exporter converts deterministic findings and supported analysis metadata into SARIF 2.1.0 reports.

The AI provider cannot modify deterministic findings, severity classifications, or risk scores.

## Security Rules

| Rule | Description | Severity |
|---|---|---|
| PY001 | Invalid Python syntax | Info |
| PY002 | Dynamic code execution using `eval()` | High |
| PY003 | Dynamic code execution using `exec()` | High |
| PY004 | Operating system command execution using `os.system()` | Medium |
| PY005 | Potentially unsafe deserialization using `pickle.load()` or `pickle.loads()` | High |
| PY006 | Possible hardcoded secrets in credential-like variables | High |
| PY007 | Subprocess execution with `shell=True` | High |

These rules detect specific potentially risky patterns. They do not provide complete vulnerability coverage and cannot guarantee that analyzed code is secure.

## Risk Assessment

Risk scoring is deterministic and independent of AI-generated content.

The `RiskEngine`:

1. Deduplicates findings when their rule ID, filename, and line number provide a complete identity.
2. Applies a severity weight to each unique finding.
3. Adjusts each weight using the finding's confidence value.
4. Calculates a score capped at 100.
5. Determines the final risk level using both the score and the highest finding severity.

### Severity weights

| Severity | Weight |
|---|---:|
| Critical | 40 |
| High | 25 |
| Medium | 12 |
| Low | 5 |
| Info | 0 |

The weighted score is calculated as:

```text
score = min(round(sum(severity_weight * confidence)), 100)
```

### Score thresholds

| Score | Risk level |
|---|---|
| 0-24 | Low |
| 25-49 | Medium |
| 50-74 | High |
| 75-100 | Critical |

The final classification cannot be lower than the highest non-informational finding severity.

**Important:** This is a heuristic risk indicator, not a probability of exploitation, a confirmed vulnerability rating, or a substitute for a professional security assessment.

## Technology Stack

### Backend

- Python
- FastAPI
- Pydantic
- HTTPX
- Python AST
- Pytest
- Ruff

### AI

- Groq API
- `openai/gpt-oss-20b` (configurable)
- Custom AI input guard
- AI review response validator
- Mock provider for local development and testing

### Frontend

- React
- TypeScript
- Vite
- CSS

### Integration and reporting

- GitHub REST API
- Read-only Pull Request and repository content access
- SARIF 2.1.0
- Standardized security findings and artifact metadata

## Project Structure

```text
pr-sentinel-ai/
|-- backend/
|   |-- app/
|   |   |-- ai/
|   |   |-- analyzers/
|   |   |-- api/
|   |   |   \-- routes/
|   |   |-- core/
|   |   |-- github/
|   |   |-- models/
|   |   |-- risk/
|   |   |-- schemas/
|   |   |-- services/
|   |   |-- config.py
|   |   |-- main.py
|   |   \-- middleware.py
|   \-- tests/
|-- frontend/
|   |-- src/
|   |-- package.json
|   |-- package-lock.json
|   \-- vite.config.ts
|-- .github/
|   \-- workflows/
|       \-- ci.yml
|-- .env.example
|-- .gitignore
|-- LICENSE
|-- requirements.txt
|-- requirements-dev.txt
\-- README.md
```

## Getting Started

### Requirements

- Python 3.14 (version used in CI; compatibility with other versions has not been verified)
- pip
- Node.js 24 (version validated in CI)
- npm
- A Groq API key for AI-powered explanations (optional)
- A GitHub fine-grained personal access token for GitHub integration (optional)

### 1. Clone the repository

```bash
git clone https://github.com/TaianeR/pr-sentinel-ai.git
cd pr-sentinel-ai
```

### 2. Create and activate a Python virtual environment

**Windows PowerShell:**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 3. Install backend dependencies

From the project root:

```powershell
python -m pip install -r requirements.txt
python -m pip install -r requirements-dev.txt
```

### 4. Configure environment variables

Create your local environment file:

```powershell
Copy-Item .env.example .env
```

Edit `.env` according to the providers you intend to use.

#### AI configuration

To enable Groq explanations:

```dotenv
AI_PROVIDER=groq
GROQ_API_KEY=your_groq_api_key
GROQ_MODEL=openai/gpt-oss-20b
AI_TIMEOUT_SECONDS=20
AI_MAX_TOKENS=2000
```

To use the mock provider without an external AI service:

```dotenv
AI_PROVIDER=mock
```

Deterministic analysis works independently of an external AI provider.

#### GitHub configuration

GitHub integration is disabled by default.

To enable it:

```dotenv
GITHUB_ENABLED=true
GITHUB_TOKEN=your_github_read_only_token
GITHUB_API_URL=https://api.github.com
GITHUB_TIMEOUT_SECONDS=15
```

`GITHUB_TOKEN` is required when GitHub integration is enabled.

**Security:** Never commit `.env` or expose API keys and access tokens.

### 5. Run the backend

From the project root:

```powershell
$env:PYTHONPATH = (Resolve-Path .\backend).Path
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --reload
```

The backend will be available at:

- API: http://127.0.0.1:8000
- Swagger documentation: http://127.0.0.1:8000/docs
- OpenAPI schema: http://127.0.0.1:8000/openapi.json
- Health check: http://127.0.0.1:8000/health

### 6. Run the frontend

Open a second terminal:

```powershell
cd frontend
npm ci
npm run dev
```

The frontend will be available at:

http://127.0.0.1:5173/

The Vite development server proxies `/api` requests to the backend at `http://127.0.0.1:8000`.

Keep both backend and frontend processes running while using the application.

### 7. Build the frontend

From the project root:

```powershell
npm run build --prefix frontend
```

The production build is generated by Vite after TypeScript compilation.

## API Usage

All application endpoints are versioned under `/api/v1`.

### Main analysis endpoints

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/v1/analyze` | Analyze one Python file |
| POST | `/api/v1/analyze/batch` | Analyze multiple Python files |
| POST | `/api/v1/github/pull-request` | Analyze a GitHub Pull Request |

### SARIF export endpoints

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/v1/analyze/sarif` | Export a single-file analysis as SARIF 2.1.0 |
| POST | `/api/v1/analyze/batch/sarif` | Export a batch analysis as SARIF 2.1.0 |
| POST | `/api/v1/github/pull-request/sarif` | Export a GitHub Pull Request analysis as SARIF 2.1.0 |

### Additional endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | API welcome information |
| GET | `/health` | Health status |
| GET | `/about` | Project information |

### Analyze Python source code

**Endpoint:**

```http
POST /api/v1/analyze
```

**Example request:**

```json
{
  "source_code": "def calculate(user_input):\n    return eval(user_input)",
  "filename": "security_test.py"
}
```

The response includes:

- Filename
- Security findings
- Risk score and classification
- Finding breakdown
- AI review status
- Explanations and recommendations when available

### Batch analysis

**Endpoint:**

```http
POST /api/v1/analyze/batch
```

This endpoint analyzes multiple Python files in one request and calculates an aggregate risk assessment.

Current limits:

- Maximum 10 files per request.
- Maximum 100,000 characters per file.
- Maximum 500,000 combined source characters.

### GitHub Pull Request analysis

**Endpoint:**

```http
POST /api/v1/github/pull-request
```

**Example request:**

```json
{
  "owner": "octocat",
  "repo": "Hello-World",
  "pull_number": 123
}
```

The integration:

1. Validates the repository owner, repository name, and Pull Request number.
2. Retrieves Pull Request metadata from GitHub.
3. Identifies the source repository and head commit SHA.
4. Retrieves the modified file list.
5. Selects supported Python files.
6. Fetches file contents from the Pull Request's head commit.
7. Sends eligible files to the batch analysis service.
8. Returns Pull Request metadata, file statistics, findings, risk assessment, and AI review.

Fork-based Pull Requests are supported.

#### Example PowerShell request

```powershell
$body = @{
    owner = "octocat"
    repo = "Hello-World"
    pull_number = 123
} | ConvertTo-Json

Invoke-RestMethod `
    -Uri "http://127.0.0.1:8000/api/v1/github/pull-request" `
    -Method Post `
    -ContentType "application/json" `
    -Body $body
```

#### GitHub token permissions

Create a fine-grained personal access token and restrict its repository access to the repositories that need to be analyzed.

Required repository permissions:

| Permission | Access |
|---|---|
| Pull requests | Read-only |
| Contents | Read-only |

The integration does not require repository write permissions.

#### GitHub integration limits

- Maximum 10 eligible Python files per Pull Request.
- Maximum 100,000 characters per Python file.
- Maximum 500,000 combined source characters.
- Maximum 10 pages of 100 files each when retrieving the changed-file list.
- Maximum 1.5 MB for an individual GitHub API response.
- GitHub request timeout configurable through `GITHUB_TIMEOUT_SECONDS`.
- Only supported Python files are analyzed.
- Non-Python and removed files are skipped.

#### Complete and partial analysis

The API reports an `analysis_status` field:

| Status | Meaning |
|---|---|
| `complete` | All eligible Python files were analyzed. |
| `partial` | One or more oversized Python files were skipped. |

When a file exceeds the supported size, the integration skips that file rather than truncating its source code.

The response includes file statistics such as:

- `analyzed`
- `analyzed_files`
- `skipped_non_python`
- `skipped_removed`
- `skipped_oversized`
- `skipped_files`

Each skipped oversized file includes a reason code.

**Important:** In a partial analysis, findings and risk scores represent only the files that were successfully analyzed. They do not represent a complete assessment of the Pull Request.

If no analyzable Python files remain, the request returns an error instead of presenting an empty result as a successful analysis.

The integration reads the Pull Request's head commit. It does not clone repositories, execute code, modify files, create commits, or merge Pull Requests.

### SARIF 2.1.0 report export

PR Sentinel AI supports exporting security analysis results in the [Static Analysis Results Interchange Format (SARIF) 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html).

SARIF is a standardized JSON format for exchanging static analysis results between security tools and development platforms.

All SARIF endpoints return:

- Content-Type: `application/sarif+json`
- SARIF version: `2.1.0`
- Tool name: `PR Sentinel AI`

The reports include deterministic findings, rule identifiers, severity information, and source locations.

The GitHub Pull Request SARIF report includes an artifact inventory in `runs[].artifacts` for analyzed Python files and oversized Python files skipped due to size limits.

Each artifact contains:

- `location.uri`: the normalized file path.
- `properties.analysis_status`: `analyzed` or `skipped` (for oversized Python files).
- `properties.skip_reason`: the reason code for an oversized Python file skipped due to its size.

Example artifact metadata for an analyzed file:

```json
{
  "location": {
    "uri": "Lib/mailbox.py"
  },
  "properties": {
    "analysis_status": "analyzed"
  }
}
```

Example artifact metadata for a skipped file:

```json
{
  "location": {
    "uri": "Lib/test/test_mailbox.py"
  },
  "properties": {
    "analysis_status": "skipped",
    "skip_reason": "file_too_large"
  }
}
```

Analyzed files are also listed in the artifact inventory, including files that produced no security findings.

Skipped oversized Python files remain identifiable in the report without including their source code. Removed and non-Python files are represented in file statistics, not as individual SARIF artifacts.

The GitHub Pull Request report preserves the analysis status and file statistics in the run properties. A partial analysis remains marked as `partial`; skipped files are not silently treated as analyzed.

SARIF export does not change the underlying deterministic findings, severity classifications, or risk assessment.

## Testing and Code Quality

The automated test suite covers:

- Python static analysis and security rules.
- Scope-aware import and alias resolution.
- Risk scoring, confidence weighting, and deduplication.
- AI input protection and response validation.
- Groq provider behavior and failure handling.
- Batch analysis and request-size protection.
- GitHub API client validation and error handling.
- Pull Request metadata and file retrieval.
- Oversized file handling and partial analysis.
- SARIF 2.1.0 report generation.
- SARIF rule definitions, findings, and severity mapping.
- SARIF artifact metadata and path normalization.
- API endpoint behavior.

### Latest local validation

**Validation performed on December 14, 2026:**

- **242 backend tests passed.**
- Ruff lint checks passed.
- Ruff formatting checks passed.
- Frontend ESLint checks passed.
- TypeScript compilation passed.
- Frontend production build passed.
- GitHub Pull Request SARIF integration test returned HTTP 200.
- SARIF version 2.1.0 confirmed.
- Analyzed and oversized skipped artifacts confirmed in the real GitHub response.

Run backend tests:

```powershell
$env:PYTHONPATH = (Resolve-Path .\backend).Path
.\.venv\Scripts\python.exe -m pytest .\backend\tests -q
```

Run Ruff:

```powershell
.\.venv\Scripts\python.exe -m ruff check .\backend
.\.venv\Scripts\python.exe -m ruff format --check .\backend
```

Run frontend lint:

```powershell
npm run lint --prefix frontend
```

Build the frontend:

```powershell
npm run build --prefix frontend
```

### Continuous Integration

GitHub Actions runs automated quality checks on pushes and pull requests targeting `main` and `master`.

The CI workflow includes:

**Backend**
- Python 3.14 (version used in CI; compatibility with other versions has not been verified) setup.
- Dependency installation.
- Ruff lint.
- Ruff formatting validation.
- Pytest backend suite.

**Frontend**
- Node.js 24 (version validated in CI) setup.
- Clean dependency installation using `npm ci`.
- ESLint validation.
- TypeScript compilation and Vite production build.

Workflow configuration: `.github/workflows/ci.yml`.

## Security Considerations

PR Sentinel AI follows several security-oriented design principles:

- Untrusted source code is analyzed but never executed.
- AI-generated explanations cannot modify deterministic findings or risk assessments.
- AI input is prepared through a dedicated input guard.
- Sensitive string literals and comments are redacted from displayed code snippets.
- GitHub requests use the official HTTPS API host.
- GitHub API redirects are not followed.
- Repository names, file paths, commit SHAs, and Pull Request numbers are validated.
- GitHub integration uses read-only repository permissions.
- File retrieval, API response sizes, request sizes, and timeouts are bounded.
- AI failures do not prevent deterministic analysis results from being returned.
- SARIF artifact metadata does not expose skipped source code.

**Important limitation:** Validating AI references against existing findings does not guarantee that every natural-language explanation or recommendation is factually correct.

This project is an analysis aid, not a substitute for professional security review.

## Current Limitations

- Python source-code analysis only.
- Detection is limited to the implemented security rules.
- GitHub Pull Request analysis is initiated through an API request; automatic webhook-triggered analysis is not implemented.
- No GitHub App integration yet.
- No automatic repository cloning or Pull Request checkout.
- No automatic code modifications, commits, or merges.
- No persistent analysis history.
- No production deployment documented.
- Risk scoring is heuristic and does not represent exploit probability.
- Static analysis cannot guarantee the absence of vulnerabilities.

## Roadmap

Potential future improvements:

- GitHub webhook integration and automated Pull Request analysis.
- GitHub App integration.
- Additional Python security rules and broader vulnerability coverage.
- Support for additional programming languages.
- Persistent analysis history and security reports.
- CI/CD integration.
- Frontend UX improvements and expanded reporting.

## License

This project is licensed under the **MIT License**. See the [LICENSE](LICENSE) file for details.

## Author

**Taiane Ribas da Silveira**

- GitHub: [github.com/TaianeR](https://github.com/TaianeR)
- LinkedIn: [linkedin.com/in/taiane-ribas-dev](https://linkedin.com/in/taiane-ribas-dev)

---

*Built as a practical project exploring Python security analysis, API architecture, GitHub integration, SARIF reporting, AI-assisted code review, and reliable software engineering.*
