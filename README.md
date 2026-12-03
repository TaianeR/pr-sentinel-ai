\# PR Sentinel AI



\*\*AI-assisted security analysis for Python code, combining deterministic static analysis, risk assessment, and validated AI explanations.\*\*



PR Sentinel AI is a Python security analysis service designed to identify potentially dangerous code patterns and explain security findings with the assistance of AI.



The project combines deterministic static analysis with an AI review layer. Security findings and risk classification are produced by the analysis engine, while the AI provides explanations based on those findings.



> \*\*Project status:\*\* Backend MVP. Python source-code analysis is implemented. GitHub Pull Request integration and frontend features are not yet implemented.



\## Key Features



\- \*\*Static analysis:\*\* Detects potentially dangerous Python code patterns using the AST.

\- \*\*Deterministic risk assessment:\*\* Calculates risk scores and classifications independently of the AI provider.

\- \*\*AI-assisted explanations:\*\* Uses Groq to generate structured explanations for detected findings.

\- \*\*Finding validation:\*\* Checks AI explanations against the original findings.

\- \*\*Graceful degradation:\*\* Static analysis and risk assessment remain available when the AI provider fails.

\- \*\*Input validation:\*\* Validates AI input and restricts it to known security rules and trusted metadata.

\- \*\*Data minimization:\*\* Does not send raw source-code snippets or evidence to the AI provider.

\- \*\*Secret redaction:\*\* Sanitizes string literals and comments from code snippets.



\## Architecture



```mermaid

flowchart TD

&#x20;   A\[Python Source Code] --> B\[FastAPI]

&#x20;   B --> C\[Python AST Analyzer]

&#x20;   C --> D\[Security Findings]

&#x20;   D --> E\[Risk Engine]

&#x20;   D --> F\[AI Input Guard]

&#x20;   E --> G\[Analysis Service]

&#x20;   F --> H\[AI Provider]

&#x20;   H --> I\[Groq]

&#x20;   H --> J\[Mock Provider]

&#x20;   I --> K\[AI Review Validator]

&#x20;   J --> K

&#x20;   K --> G

&#x20;   G --> L\[Structured API Response]

```



The architecture separates deterministic security analysis from AI-generated explanations.



The AI provider cannot create, remove, or reclassify security findings, nor modify the deterministic risk assessment.



\## Security Rules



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



\## Technology Stack



\- \*\*Language:\*\* Python

\- \*\*API:\*\* FastAPI

\- \*\*Data validation:\*\* Pydantic

\- \*\*HTTP client:\*\* HTTPX

\- \*\*AI provider:\*\* Groq API

\- \*\*AI model:\*\* `openai/gpt-oss-20b` (configurable)

\- \*\*Static analysis:\*\* Python AST

\- \*\*Testing:\*\* Pytest

\- \*\*Code quality:\*\* Ruff



\## Project Structure



```text

pr-sentinel-ai/

├── backend/

│   ├── app/

│   │   ├── ai/

│   │   │   ├── groq\_provider.py

│   │   │   ├── input\_guard.py

│   │   │   ├── mock\_provider.py

│   │   │   ├── provider.py

│   │   │   ├── provider\_factory.py

│   │   │   └── review\_validator.py

│   │   ├── analyzers/

│   │   │   └── python\_analyzer.py

│   │   ├── api/

│   │   │   └── routes/

│   │   │       └── analysis.py

│   │   ├── risk/

│   │   │   └── risk\_engine.py

│   │   ├── schemas/

│   │   │   ├── ai\_review.py

│   │   │   └── analysis.py

│   │   ├── services/

│   │   │   └── analysis\_service.py

│   │   ├── config.py

│   │   └── main.py

│   └── tests/

├── .env.example

├── .gitignore

├── LICENSE

├── requirements.txt

└── requirements-dev.txt

```



\## Getting Started



\### Requirements



\- Python 3.11 or newer

\- pip

\- A Groq API key for AI-powered explanations



\### 1. Clone the repository



```bash

git clone https://github.com/TaianeR/pr-sentinel-ai.git

cd pr-sentinel-ai

```



\### 2. Create a virtual environment



\*\*Windows PowerShell:\*\*



```powershell

python -m venv .venv

.\\.venv\\Scripts\\Activate.ps1

```



\### 3. Install dependencies



```powershell

python -m pip install -r requirements.txt

python -m pip install -r requirements-dev.txt

```



\### 4. Configure environment variables



Copy the example configuration:



```powershell

Copy-Item .env.example .env

```



Edit `.env` and configure your Groq API key:



```dotenv

AI\_PROVIDER=groq

GROQ\_API\_KEY=your\_groq\_api\_key

GROQ\_MODEL=openai/gpt-oss-20b



AI\_TIMEOUT\_SECONDS=20

AI\_MAX\_TOKENS=2000

```



\*\*Important:\*\* Never commit your `.env` file or expose your API key.



\### 5. Run the API



```powershell

python -m uvicorn app.main:app --app-dir backend --reload

```



The API will be available at:



\- API: http://127.0.0.1:8000

\- Swagger documentation: http://127.0.0.1:8000/docs

\- OpenAPI schema: http://127.0.0.1:8000/openapi.json



\## API Usage



\### Analyze Python source code



\*\*Endpoint:\*\*



```http

POST /api/v1/analyze

```



\*\*Example request:\*\*



```json

{

&#x20; "source\_code": "def calculate(user\_input):\\n    return eval(user\_input)",

&#x20; "filename": "security\_test.py"

}

```



The response includes detected findings, deterministic risk assessment, and AI-generated explanations when the provider is available.



\## Risk Assessment



Risk assessment is calculated independently of AI-generated content.



The engine considers finding severity and confidence, applies its scoring logic, and determines an overall risk classification.



The AI layer provides context and explanations but does not control the risk score or classification.



\## Testing and Code Quality



The project has been validated with automated tests and code-quality checks.



Latest recorded validation:



\- \*\*94 automated tests passed\*\*

\- Ruff lint checks passed

\- Ruff formatting checks passed

\- Groq provider integration tested successfully

\- FastAPI analysis endpoint tested successfully



Run the test suite:



```powershell

python -m pytest .\\backend\\tests -v

```



Run Ruff:



```powershell

ruff check .\\backend

ruff format --check .\\backend

```



\## Security Considerations



PR Sentinel AI follows several security-oriented design principles:



\- Untrusted source code is analyzed but never executed.

\- AI-generated explanations cannot modify deterministic findings or risk assessments.

\- AI input is validated against known rules and trusted metadata.

\- Raw source snippets and evidence are not sent to the AI provider.

\- Sensitive string literals and comments are redacted from code snippets.

\- AI failures do not prevent deterministic analysis results from being returned.



\*\*Important limitation:\*\* Finding validation checks the identity of findings referenced by the AI. It does not guarantee that every natural-language explanation or recommendation is factually correct.



This project is an analysis aid, not a substitute for professional security review.



\## Current Limitations



\- Python source-code analysis only.

\- No GitHub App integration yet.

\- No automatic repository cloning or Pull Request checkout.

\- No automatic code modifications, commits, or merges.

\- No frontend dashboard implemented yet.



\## Roadmap



Planned improvements include:



\- GitHub Pull Request integration.

\- Automated analysis triggered by repository events.

\- Support for additional programming languages.

\- Security reporting and analysis history.

\- Frontend dashboard.

\- CI/CD integration.



\## License



This project is licensed under the \*\*MIT License\*\*. See the \[LICENSE](LICENSE) file for details.



\## Author



\*\*Taiane Ribas da Silveira\*\*



\- GitHub: \[github.com/TaianeR](https://github.com/TaianeR)

\- LinkedIn: \[linkedin.com/in/taiane-ribas-dev](https://linkedin.com/in/taiane-ribas-dev)



\---



\*Built as a practical project exploring Python security analysis, API architecture, AI integration, and reliable software engineering.\*

