---
title: VulnGraph
emoji: 🛡️
colorFrom: green
colorTo: blue
sdk: docker
app_port: 7860
pinned: false
---
# VulnGraph

**AI-powered Application Security Posture Management (ASPM) platform.** Scans codebases for vulnerabilities and secrets, models attack paths as a graph, and generates LLM-powered explanations and code patches.

> ⚠️ **The live demo is read-only.** It shows real scanner results for a small, made-up vulnerable project. Scans, LLM explanations, and agent patches need a local installation with Neo4j and Ollama.

**[Open the live demo](https://vulngraph-mkr.streamlit.app/)**

[![The findings page of the demo: a list of ten fixes linked to the files they affect, with steps for the selected one](docs/dashboard.png)](https://vulngraph-mkr.streamlit.app/)

---

## What It Does

- **Scans** codebases using Gitleaks (secrets), Trivy (CVEs), and Bandit (SAST)
- **Models** findings as a Neo4j attack graph — files connected to vulnerabilities and secrets
- **Explains** each finding using a local LLM (llama3.2:3b via Ollama) augmented with RAG retrieval from a CWE/OWASP/Bandit knowledge base
- **Patches** vulnerabilities using a deterministic 5-step agentic pipeline
- **Exposes** tools over MCP so Claude Desktop and other AI clients can query your attack graph
- **Evaluates** LLM explanation quality using a custom RAGAS harness (relevancy, faithfulness, CWE accuracy)
- **Generates** SBOMs in CycloneDX and SPDX formats

---

## Architecture

```
Scanners                 Graph DB            AI Layer
─────────────────        ──────────          ──────────────────────────
Gitleaks (secrets)  ──►  Neo4j          ──►  LLM explanations (Ollama)
Trivy (CVEs)        ──►  Attack graph   ──►  RAG pipeline (ChromaDB)
Bandit (SAST)       ──►  File nodes     ──►  Agent + patch generation
                                             MCP server
                         FastAPI ──► Streamlit Dashboard
```

---

## Real Findings

Tested against four codebases:

| Target | Gitleaks | Trivy | Bandit | Notable |
|--------|----------|-------|--------|---------|
| VulnGraph itself | HF token, AWS key | 2 CVEs | 11 findings | Own codebase |
| dvpwa (vulnerable Python app) | 0 | 48 CVEs | 2 findings | SQL injection (B608), MD5 (B324), PyYAML CRITICAL (CVE-2017-18342) |
| secretsandstuff | AWS key, GitHub token | 2 findings | 0 | Secret detection demo |
| Juice Shop | 11 secrets | 9 findings | 0 | JWT tokens, private keys, Docker misconfigs |

---

## Local Setup

### Prerequisites

- Python 3.12
- Docker
- [Ollama](https://ollama.ai)
- Gitleaks and Trivy executables in `tools/`
### Download scanner tools
Download and place in `tools/` directory:
- [Gitleaks](https://github.com/gitleaks/gitleaks/releases) — rename to `gitleaks.exe`
- [Trivy](https://github.com/aquasecurity/trivy/releases) — rename to `trivy.exe`

### 1. Clone and install

```bash
git clone https://github.com/your-username/VulnGraph
cd VulnGraph
python -m venv .venv
.venv\Scripts\activate      # Windows
pip install -r requirements.txt
```

### 2. Start Neo4j

```bash
docker run -d \
  --name vulngraph-neo4j \
  -p 7474:7474 -p 7687:7687 \
  -e NEO4J_AUTH=neo4j/vulngraph123 \
  neo4j:5.25-community
```

### 3. Start Ollama and pull model

```bash
ollama serve
ollama pull llama3.2:3b
```

### 4. Configure environment

```bash
cp .env.example .env
# Edit .env with your values
```

`.env`:
```
NEO4J_URI=bolt://localhost:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=vulngraph123
OLLAMA_URL=http://localhost:11434
OLLAMA_MODEL=llama3.2:3b
```

### 5. Seed knowledge base

```bash
cd app
python rag.py
```

### 6. Run

```bash
# Dashboard
streamlit run app/main.py

# API (separate terminal)
cd app
uvicorn api:app --reload --port 8000
```

---

## Scanning

### Scan a project

On **Start**, enter the full path of a folder on your computer or a link to a public GitHub repository, and click **Scan**. Every project keeps its own findings, explanations and dismissals, and **Findings** has a menu to change between them. **Scan again** repeats a scan. For a repository it downloads the current version first.

- A folder is only read. A repository is downloaded without its history to `data/repos`, up to 200 MB and 2 minutes.
- Only a browser on the computer that runs VulnGraph can add projects or see them. Other devices in your network see at most the results for VulnGraph's own code.
- Bandit and Trivy settings in the scanned project (`.bandit`, `trivy.yaml`, `.trivyignore`) are ignored, because downloaded code could use them to hide findings. Use **Dismiss** instead. Comments such as `# nosec` and a `.gitleaksignore` file still work.
- `node_modules`, `.venv`, `venv`, `.git` and `__pycache__` are skipped.

The API, the MCP server and the commands below cover VulnGraph's own code only.

### Scan from Python, without storing the results

```python
from scanner import scan_all
results = scan_all(target_dir="/path/to/repo")  # raises ScannerError if a scanner fails
```

### Scan via API (Git URL)

```bash
curl -X POST http://localhost:8000/scan/repo \
  -H "Content-Type: application/json" \
  -d '{"repo_url": "https://github.com/anxolerd/dvpwa"}'
```

> Note: `/scan/repo` accepts only `https://github.com/owner/repo` URLs, up to 200 MB and 2 minutes to clone. It reports the number of findings per scanner in `GET /scan/status` and does not store them in Neo4j.

### Generate LLM explanations

```bash
python app/llm.py
```

### Generate patch for a finding

```bash
python app/agent.py --finding B404
```

### Work through the findings

On a new installation the dashboard opens on **Start**, which shows what a scan still needs. Once there are results it opens on **Findings**, with the project that was scanned last.

The list shows **Fixes** first: one entry per piece of work instead of one per scanner alert, so all CVEs of a package are one upgrade. Leaked secrets come first, then CVEs on [CISA's list of known exploited vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), then the scanners' severity. **Findings** and **Table** show every alert, and the table exports to CSV. The address in the browser keeps the view, the open item and the filters, so you can bookmark or share it.

A finding in several places lists all of them. Choose one to see its code, and to draft a patch for that file.

Use **Dismiss** for an accepted risk or a false positive. The next item opens, and **Undo** brings the last one back. The reason is stored in Neo4j and survives a rescan. The finding opens again if a later scan sees it in another file or on more lines, or if CISA adds the CVE to its list.

CISA's list is downloaded with every scan and by **Refresh**, and saved in `data/kev.json`. Without a connection the saved copy stays in use. The list is not complete, so a CVE missing from it may still be exploited.

---

## MCP Server (Claude Desktop)

Exposes VulnGraph tools over the Model Context Protocol so Claude Desktop can query your attack graph, retrieve security context, and generate patches.

Add to `%APPDATA%\Claude\claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "vulngraph": {
      "command": "C:\\path\\to\\VulnGraph\\.venv\\Scripts\\python.exe",
      "args": ["C:\\path\\to\\VulnGraph\\app\\mcp_server.py"]
    }
  }
}
```

Available tools: `query_attack_graph`, `search_knowledge_base`, `get_file_context`, `generate_patch`, `get_finding_explanation`

---

## Public Demo

The [live demo](https://vulngraph-mkr.streamlit.app/) runs on [Streamlit Community Cloud](https://docs.streamlit.io/deploy/streamlit-community-cloud) from `main`, with entrypoint `app/main.py`. It installs only `app/requirements.txt` and needs no secrets: without `NEO4J_URI` the dashboard starts in read-only demo mode and shows `app/demo_data.json`. New commits on `main` are deployed automatically.

To replace the hand-written example texts with real output from your own model:

```bash
ollama pull llama3.2:3b
python app/demo.py --llm
```

Read the result, then commit `app/demo_data.json`. Each text is labelled with the model that wrote it. `python app/demo.py` scans the sample project again and restores the hand-written texts.

---

## API Access

The API is not hosted publicly. If you deploy it, it protects itself:

| Caller | Read endpoints | Actions (`/scan`, `/scan/status`, `/scan/repo`, `/explain`, `/agent/fix`, `/sbom`) |
|--------|----------------|---------|
| Same machine, no key configured | Live data | Allowed |
| Correct `X-API-Key` header | Live data | Allowed |
| Anyone else | Sample data | Refused |

A public server without a key is locked, not open. The `X-VulnGraph-Data` response header says whether data is `live` or `sample`. Scans run one at a time and are limited per hour.

| Variable | Default | Purpose |
|----------|---------|---------|
| `VULNGRAPH_API_KEY` | not set | API: key that unlocks live data and actions. Create one with `python -c "import secrets; print(secrets.token_urlsafe(32))"` |
| `VULNGRAPH_ALLOWED_ORIGINS` | local dashboard | API: comma-separated websites whose pages may call the API |
| `VULNGRAPH_SCANS_PER_HOUR` | `6` | API: scan limit |
| `VULNGRAPH_MAX_CLONE_MB` | `200` | API: largest repository `/scan/repo` will clone |
| `VULNGRAPH_DEMO` | on, unless `NEO4J_URI` is set | Dashboard: show only sample data and disable scans and patches |

Behind a reverse proxy of your own, always set `VULNGRAPH_API_KEY`.

---

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Service health check |
| GET | `/stats` | Scan metrics |
| GET | `/findings` | All findings (filterable by severity, source) |
| GET | `/findings/{id}` | Single finding with LLM explanation |
| GET | `/graph` | Attack path graph as JSON |
| GET | `/sbom` | SBOM in CycloneDX or SPDX format |
| POST | `/scan` | Trigger full scan |
| GET | `/scan/status` | Outcome of the last scan, including failed scanners |
| POST | `/scan/repo` | Scan a public GitHub repo by URL |
| POST | `/explain` | Generate LLM explanations |
| POST | `/agent/fix` | Run agent to generate code patch |

---
## CI/CD

[![Security Scan](https://github.com/MKR-24/VulnGraph/actions/workflows/scan.yml/badge.svg)](https://github.com/MKR-24/VulnGraph/actions/workflows/scan.yml)

**`scan.yml`** — triggers on every push and PR
- Runs Bandit (SAST) and Trivy (SCA)
- Posts findings summary as PR comment
- Fails workflow if CRITICAL CVEs are found
- Uploads scan reports as artifacts (30-day retention)

**`eval.yml`** — runs every Monday
- Evaluates LLM explanation quality against ground truth dataset
- Fails if pass rate drops below 50%
- Tracks score trends via GitHub Actions artifacts
## LLM Evaluation

Measures explanation quality against a ground truth dataset using three metrics:

- **Relevancy (50%)** — does the explanation address the actual vulnerability?
- **Faithfulness (30%)** — does it align with RAG-retrieved context?
- **CWE Accuracy (20%)** — was the correct CWE identified?

```bash
python app/eval.py
```

Model comparison results:

| Model | Pass Rate | Avg Overall |
|-------|-----------|-------------|
| llama3.2:3b | 66.7% | 0.600 |
| phi3 | 33.3% | 0.547 |
| gemma2:2b | 33.3% | 0.563 |
| qwen2.5:1.5b | 16.7% | 0.538 |

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Scanners | Gitleaks, Trivy, Bandit |
| Graph DB | Neo4j 5.25 |
| LLM | llama3.2:3b via Ollama |
| RAG | ChromaDB + sentence-transformers + BM25 hybrid |
| Backend | FastAPI |
| Frontend | Streamlit |
| Agent | Deterministic 5-step pipeline |
| MCP | Model Context Protocol (Anthropic) |
| CI/CD | GitHub Actions |
| Deployment | Streamlit Community Cloud |

---

## Project Structure

```
VulnGraph/
├── app/
│   ├── main.py          # Streamlit dashboard: start and findings pages, navigation
│   ├── api.py           # FastAPI backend
│   ├── scanner.py       # Gitleaks + Trivy + Bandit pipeline
│   ├── llm.py           # LLM explanation generation
│   ├── rag.py           # ChromaDB RAG + BM25 hybrid retrieval
│   ├── schemas.py       # Pydantic validation models
│   ├── eval.py          # LLM evaluation harness
│   ├── agent.py         # Deterministic agentic pipeline
│   ├── tools.py         # Agent tool implementations
│   ├── mcp_server.py    # MCP server
│   ├── projects.py      # Folders and repositories that were scanned, kept apart
│   ├── same_machine.py  # Tells a local browser from another device
│   ├── fixes.py         # Groups findings into fixes, most urgent first
│   ├── kev.py           # CISA's list of known exploited vulnerabilities
│   ├── triage.py        # Dismissed findings and their reasons
│   ├── ui.py            # Dashboard styles and wording
│   ├── graph_view.py    # Attack graph component
│   └── app_pages/
│       └── dashboard.py # Explanation quality page
├── .streamlit/config.toml  # Dashboard theme
├── .github/workflows/
│   ├── scan.yml         # Security scan CI
│   └── eval.yml         # LLM eval CI
├── data/
│   └── chroma/          # ChromaDB vector store
├── tools/               # Gitleaks and Trivy executables
└── gitleaks.toml        # Custom secret detection rules
```
## RAG Pipeline

VulnGraph uses a hybrid retrieval system combining vector search and BM25 keyword search for accurate security context retrieval.

### How it works

1. **Query expansion** — finding IDs are expanded with domain-specific terms (e.g. `B404` → `B404 subprocess import command injection OS command CWE-78`)
2. **Metadata filtering** — Bandit findings only search Bandit + OWASP docs, CVE findings only search CWE + OWASP docs, preventing cross-source contamination
3. **Vector search** — ChromaDB with `all-MiniLM-L6-v2` embeddings retrieves semantically similar documents
4. **BM25 search** — keyword search finds exact rule ID matches that vector search misses
5. **Fusion scoring** — results combined with weighted score: Vector (60%) + BM25 (40%)

### Impact

Before hybrid RAG, B404 retrieval returned unrelated crypto documents (B304 at 34.6%). After:

| Finding | Before | After |
|---------|--------|-------|
| B404 | B304 weak cipher (34.6%) | B404 subprocess (74.0%) |
| B105 | Unknown | B105 hardcoded password (80.0%) |

Knowledge base: 120 documents — 26 CWE definitions, 10 OWASP Top 10 (2025), 84 Bandit rules

## Accepted Security Findings

The Security Scan fails on any critical CVE except the reviewed exceptions in [`.trivyignore.yaml`](.trivyignore.yaml).

| CVE | Package | Severity | Status |
|-----|---------|----------|--------|
| CVE-2026-45829 | chromadb 1.5.9 | CRITICAL | No fix available. Accepted until 2027-03-25 |
| CVE-2026-45833 | chromadb 1.5.9 | CRITICAL | No fix available. Accepted until 2027-03-25 |
| CVE-2026-45830 | chromadb 1.5.9 | HIGH | No fix available. Accepted until 2027-03-25 |
| CVE-2026-45831 | chromadb 1.5.9 | HIGH | No fix available. Accepted until 2027-03-25 |

**Why they are accepted:** the two critical flaws are in ChromaDB's HTTP server, which can be told to load a malicious model. The two high ones let a logged-in user reach another tenant's data. VulnGraph never runs that server and has no ChromaDB users or tenants to separate. It uses ChromaDB inside its own process, with one fixed model and no `trust_remote_code`. The advisories do not discuss this kind of use; the conclusion comes from reviewing the code.

**When this stops being true:** if you run ChromaDB as a server, share one ChromaDB database between users, let users choose the model or collection settings, or use a `data/chroma` folder from someone you don't trust.

Each exception covers one CVE in this exact version. When it expires or `chromadb` is upgraded, the CVE is reported again, and the critical ones fail the scan until someone reviews them.
