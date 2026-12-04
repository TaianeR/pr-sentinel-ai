# PR Sentinel AI

**AI-assisted security analysis for Python code and GitHub Pull Requests, combining deterministic static analysis, risk assessment, and validated AI explanations.**

PR Sentinel AI is a Python security analysis platform designed to identify potentially dangerous code patterns, assess security risks, and provide contextual explanations with the assistance of AI.

The project combines deterministic static analysis, a risk assessment engine, optional AI-powered explanations, and GitHub Pull Request integration.

Security findings and risk classifications are generated independently of AI. The AI layer explains existing findings but cannot create, remove, or reclassify them.

> **Project status:** Backend MVP with Python static analysis, batch analysis, Groq integration, and GitHub Pull Request analysis.

## Key Features

- **Static analysis:** Detects potentially dangerous Python code patterns using the Abstract Syntax Tree (AST).
- **Deterministic risk assessment:** Calculates risk scores and classifications independently of AI.
- **AI-assisted explanations:** Uses Groq to generate structured explanations for detected findings.
- **Finding validation:** Validates AI explanations against the original security findings.
- **Graceful degradation:** Static analysis remains available when the AI provider fails.
- **Batch analysis:** Analyzes multiple Python files with configurable limits.
- **GitHub Pull Request analysis:** Retrieves and analyzes Python files from a Pull Request using the GitHub REST API.
- **Fork support:** Supports Pull Requests originating from fork repositories.
- **Input validation:** Restricts AI input to known security rules and trusted metadata.
- **Data minimization:** Does not send raw source-code snippets or evidence to the AI provider.
- **Secret redaction:** Sanitizes sensitive string literals and comments from code snippets.
- **Request protection:** Enforces request-size limits and validates external repository data.

## Architecture

```mermaid
flowchart TD
    A[Python Source Code] --> B[FastAPI]
    P[GitHub Pull Request] --> GH[GitHub Client]
    GH --> PR[Pull Request Service]
    PR --> B
    B --> C[Python AST Analyzer]
    C --> D[Security Findings]
    D --> E[Risk Engine]
    D --> F[AI Input Guard]
    E --> G[Analysis Service]
    F --> H[AI Provider]
    H --> I[Groq]
    H --> J[Mock Provider]
    I --> K[AI Review Validator]
    J --> K
    K --> G
    G --> L[Structured API Response]
```

The architecture separates deterministic security analysis from AI-generated explanations.

The GitHub integration retrieves Pull Request metadata and Python file contents at the Pull Request's head commit. Retrieved files are sent to the existing analysis service.

The AI provider cannot create, remove, or reclassify security findings, nor modify the deterministic risk assessment.

## Security Rules

| Rule | Description | Severity |
|---|---|---|
| PY001 | Invalid Python syntax | Info |
| PY002 | Dynamic code execution using `eval()` | High |
| PY003 | Dynamic code execution using `exec()` | High |
| PY004 | Operating system command execution | Medium |
| PY005 | Potentially unsafe deserialization using `pickle` | High |
| PY006 | Possible hardcoded secrets | High |
| PY007 | Subprocess execution with `shell=True` | High |

These rules identify potentially risky patterns. They do not replace a complete security audit or guarantee that code is free from vulnerabilities.

## Technology Stack

- **Language:** Python
- **API:** FastAPI
- **Data validation:** Pydantic
- **HTTP client:** HTTPX
- **GitHub integration:** GitHub REST API
- **AI provider:** Groq API
- **AI model:** `openai/gpt-oss-20b` (configurable)
- **Static analysis:** Python AST
- **Testing:** Pytest
- **Code quality:** Ruff

## Project Structure

```text
pr-sentinel-ai/
├── backend/
│   ├── app/
│   │   ├── ai/
│   │   │   ├── groq_provider.py
│   │   │   ├── input_guard.py
│   │   │   ├── mock_provider.py
│   │   │   ├── provider.py
│   │   │   ├── provider_factory.py
│   │   │   └── review_validator.py
│   │   ├── analyzers/
│   │   │   └── python_analyzer.py
│   │   ├── api/
│   │   │   └── routes/
│   │   │       ├── analysis.py
│   │   │       └── github.py
│   │   ├── github/
│   │   │   ├── client.py
│   │   │   └── pull_request_service.py
│   │   ├── risk/
│   │   │   └── risk_engine.py
│   │   ├── schemas/
│   │   │   ├── ai_review.py
│   │   │   ├── analysis.py
│   │   │   └── github.py
│   │   ├── services/
│   │   │   └── analysis_service.py
│   │   ├── config.py
│   │   ├── main.py
│   │   └── middleware.py
│   └── tests/
├── .env.example
├── .gitignore
├── LICENSE
├── requirements.txt
└── requirements-dev.txt
```

## Getting Started

### Requirements

- Python 3.11 or newer
- pip
- A Groq API key for AI-powered explanations (optional)
- A GitHub fine-grained personal access token for GitHub integration (optional)

### 1. Clone the repository

```bash
git clone https://github.com/TaianeR/pr-sentinel-ai.git
cd pr-sentinel-ai
```

### 2. Create a virtual environment

**Windows PowerShell:**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```powershell
python -m pip install -r requirements.txt
python -m pip install -r requirements-dev.txt
```

### 4. Configure environment variables

Copy the example configuration:

```powershell
Copy-Item .env.example .env
```

Edit `.env` and configure the providers you intend to use.

**Example — AI configuration:**

```dotenv
AI_PROVIDER=groq
GROQ_API_KEY=your_groq_api_key
GROQ_MODEL=openai/gpt-oss-20b

AI_TIMEOUT_SECONDS=20
AI_MAX_TOKENS=2000
```

To use deterministic analysis without an external AI provider:

```dotenv
AI_PROVIDER=mock
```

**Important:** Never commit your `.env` file or expose API keys and access tokens.

### 5. Run the API

From the project root:

```powershell
python -m uvicorn app.main:app --app-dir backend --reload
```

The API will be available at:

- API: http://127.0.0.1:8000
- Swagger documentation: http://127.0.0.1:8000/docs
- OpenAPI schema: http://127.0.0.1:8000/openapi.json

## API Usage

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

The response includes detected findings, deterministic risk assessment, and AI-generated explanations when the provider is available.

### Batch analysis

**Endpoint:**

```http
POST /api/v1/analyze/batch
```

This endpoint analyzes multiple Python files in a single request.

Current limits:

- Maximum 10 files per request.
- Maximum 100,000 characters per file.
- Maximum 500,000 combined source characters.

### GitHub Pull Request analysis

PR Sentinel AI can retrieve and analyze Python files from an existing GitHub Pull Request.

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

The endpoint:

1. Validates the repository owner, repository name, and Pull Request number.
2. Retrieves Pull Request metadata from GitHub.
3. Identifies the source repository and head commit SHA.
4. Retrieves the modified file list.
5. Fetches supported Python files from the Pull Request's head commit.
6. Sends the files to the existing batch analysis service.
7. Returns Pull Request metadata, file statistics, findings, risk assessment, and AI review.

The integration supports fork-based Pull Requests.

**Example PowerShell request:**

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

#### GitHub integration configuration

GitHub integration is disabled by default.

To enable it, configure the following variables in `.env`:

```dotenv
GITHUB_ENABLED=true
GITHUB_TOKEN=your_github_read_only_token
GITHUB_API_URL=https://api.github.com
GITHUB_TIMEOUT_SECONDS=15
```

**Token permissions**

Create a GitHub fine-grained personal access token and restrict its repository access to the repositories that need to be analyzed.

Use these repository permissions:

| Permission | Access |
|---|---|
| Pull requests | Read-only |
| Contents | Read-only |

The integration does not require write permissions to repositories.

Keep the token in the local `.env` file. Never commit it or share it publicly.

#### GitHub integration limits

The current implementation applies the following limits:

- Maximum 10 Python files per Pull Request.
- Maximum 100,000 characters per Python file.
- Maximum 500,000 combined source characters.
- Bounded GitHub API pagination.
- Maximum 10 pages of 100 files each.
- Maximum 1.5 MB for an individual content API response.
- HTTP timeout configured through `GITHUB_TIMEOUT_SECONDS`.

Only supported Python files are analyzed. Non-Python and removed files are skipped.

The integration reads the Pull Request's head commit. It does not clone repositories, execute code, modify files, create commits, or merge Pull Requests.

## Risk Assessment

Risk assessment is calculated independently of AI-generated content.

The engine considers finding severity and confidence, applies its scoring logic, and determines an overall risk classification.

The AI layer provides context and explanations but does not control the risk score or classification.

## Testing and Code Quality

The project includes automated tests covering:

- Static analysis and security rules.
- Risk scoring and classification.
- AI input validation and response validation.
- Groq provider behavior and failure handling.
- Batch analysis and request-size protection.
- GitHub API client validation and error handling.
- Pull Request metadata and file retrieval.
- GitHub API endpoint behavior.

**Latest recorded validation:**

- **216 automated tests passed**
- Ruff lint checks passed.
- Ruff formatting checks passed.

Run the test suite:

```powershell
python -m pytest .\backend\tests -v
```

Run Ruff:

```powershell
python -m ruff check .\backend
python -m ruff format --check .\backend
```

## Security Considerations

PR Sentinel AI follows several security-oriented design principles:

- Untrusted source code is analyzed but never executed.
- AI-generated explanations cannot modify deterministic findings or risk assessments.
- AI input is validated against known rules and trusted metadata.
- Raw source snippets and evidence are not sent to the AI provider.
- Sensitive string literals and comments are redacted from code snippets.
- GitHub API requests use the official HTTPS API host.
- GitHub API redirects are not followed.
- Repository names, file paths, commit SHAs, and Pull Request numbers are validated.
- GitHub integration uses read-only repository permissions.
- File retrieval and response sizes are bounded.
- AI failures do not prevent deterministic analysis results from being returned.

**Important limitation:** Finding validation checks the identity of findings referenced by the AI. It does not guarantee that every natural-language explanation or recommendation is factually correct.

This project is an analysis aid, not a substitute for professional security review.

## Current Limitations

- Python source-code analysis only.
- GitHub Pull Request analysis is initiated through an API request; automatic webhook-triggered analysis is not implemented.
- No GitHub App integration yet.
- No automatic repository cloning or Pull Request checkout.
- No automatic code modifications, commits, or merges.
- No frontend dashboard implemented yet.
- No persistent analysis history implemented yet.

## Roadmap

Planned improvements include:

- GitHub webhook integration and automated Pull Request analysis.
- GitHub App integration.
- Support for additional programming languages.
- Security reporting and analysis history.
- Frontend dashboard.
- CI/CD integration.

## License

This project is licensed under the **MIT License**. See the [LICENSE](LICENSE) file for details.

## Author

**Taiane Ribas da Silveira**

- GitHub: [github.com/TaianeR](https://github.com/TaianeR)
- LinkedIn: [linkedin.com/in/taiane-ribas-dev](https://linkedin.com/in/taiane-ribas-dev)

---

*Built as a practical project exploring Python security analysis, API architecture, GitHub integration, AI-assisted code review, and reliable software engineering.*
