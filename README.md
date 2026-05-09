# BiometricGuard — Multi-Agent Biometric Authentication Security System

A production-grade multi-agent AI system built with LangGraph, LangChain, and Groq for real-time biometric authentication threat detection. Built as part of a multi-agent systems module.

---

## Architecture Overview

BiometricGuard uses a **hierarchical multi-agent pipeline** orchestrated by LangGraph. Each authentication event flows through a chain of specialized agents, with Human-in-the-Loop (HITL) intervention for high-risk decisions.


---

## Features

- **LangGraph Orchestration** — Sequential and conditional routing across agents with persistent state via MemorySaver
- **Agentic RAG** — ChromaDB vector store with SentenceTransformers embeddings, queried dynamically by attack type
- **Human-in-the-Loop (HITL)** — Pipeline pauses before high-risk decisions; operator resumes via API or UI
- **Prompt A/B Evaluation** — Sensitive vs Conservative anomaly detection modes benchmarked across test scenarios
- **FastAPI Backend** — Full REST API for event submission, HITL decisions, assistant queries, and data retrieval
- **Streamlit Frontend** — Operator dashboard with live pipeline, HITL panel, knowledge assistant, and incident history
- **MITRE ATT&CK Integration** — Attack type mapped to MITRE techniques (T1110, T1550, T1078, T1566)
- **NIST NVD CVE Live Data** — Real-time vulnerability lookup for detected attack types
- **SQLite Database** — Persistent storage for auth events, user profiles, and incident reports

---

## Project Structure

---

## Agents

### Supervisor Agent
First-pass triage. Compares the incoming event against user history and routes to `CLEAR` (legitimate, skip pipeline) or `INVESTIGATE` (proceed to full analysis).

### Anomaly Detector Agent
Detects attack patterns using one of two prompt strategies:
- **Prompt A — Sensitive Mode**: Prioritizes recall. Flags anything with weak signals. Best for high-security environments.
- **Prompt B — Conservative Mode**: Prioritizes precision. Requires multiple strong signals before escalating. Best for reducing false positives.

Attack types detected: `REPLAY_ATTACK`, `BRUTE_FORCE`, `DEEPFAKE_INJECTION`, `PRESENTATION_ATTACK`, `ACCOUNT_COMPROMISE`, `NORMAL`

### RAG Agent
Queries ChromaDB with attack-type-specific queries. Retrieves relevant knowledge base chunks, enriches with MITRE ATT&CK technique summaries and live NIST CVE data. Produces structured knowledge context for the Decision Agent.

### Decision Agent
Synthesizes all upstream outputs into a formal verdict (`LEGITIMATE`, `SUSPICIOUS`, `CONFIRMED_ATTACK`), assigns a risk score (0–10), recommends an action, and flags whether human review is required.

### Reporting Agent
Generates a full markdown incident report using the LLM, saves it to `reports/`, persists the incident to SQLite, and updates the user's risk profile.

### Knowledge Assistant
RAG-powered conversational assistant for security operators. Classifies questions into `KNOWLEDGE`, `INCIDENTS`, `LIVE_DATA`, or `GENERAL` and gathers context accordingly. Supports multi-turn conversation via session history.

---

## Graphs

### Monitoring Graph (`monitoring_graph.py`)
Main pipeline graph. Uses `interrupt_before=["human_review"]` to pause execution for HITL. Resumes via `resume_monitoring_graph()` after operator decision.

**Nodes:** `supervisor` → `anomaly_detector` → `rag_agent` → `decision_agent` → `human_review` (interrupt) → `reporting_agent`

**Conditional edges:**
- After supervisor: `CLEAR` → `clear_event` | `INVESTIGATE` → `anomaly_detector`
- After decision: `requires_human=True` → `human_review` | `False` → `reporting_agent`

### Assistant Graph (`assistant_graph.py`)
Single-node graph for the knowledge assistant. Maintains conversation history across turns via MemorySaver and session IDs.

---

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/health` | Health check |
| POST | `/analyze` | Submit auth event to full pipeline |
| POST | `/human-decision` | Submit operator HITL decision |
| POST | `/assistant` | Ask knowledge assistant a question |
| POST | `/assistant/reset` | Reset assistant conversation |
| GET | `/events` | Fetch recent authentication events |
| GET | `/incidents` | Fetch recent incident reports |
| POST | `/evaluate-prompts` | Trigger A/B evaluation (background) |

### Example: Submit an Event
```bash
curl -X POST http://localhost:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "user_id": "user_001",
    "similarity_score": 0.99,
    "attempt_number": 1,
    "device_id": "device_unknown",
    "location": "Beijing",
    "modality": "face",
    "prompt_version": "A"
  }'
```

### Example: Submit HITL Decision
```bash
curl -X POST http://localhost:8000/human-decision \
  -H "Content-Type: application/json" \
  -d '{
    "thread_id": "<thread_id_from_analyze_response>",
    "action": "BLOCK_IMMEDIATELY",
    "decided_by": "operator_alice"
  }'
```

---

## Setup & Installation

### 1. Clone and install dependencies

```bash
git clone <your-repo-url>
cd BiometricGuard
pip install -r requirements.txt
```

### 2. Configure environment variables

```bash
cp .env.example .env
```

Edit `.env`:
GROQ_API_KEY=your_groq_api_key_here

### 3. Initialize the system

```bash
python setup.py
```

This will:
- Initialize the SQLite database
- Ingest the knowledge base into ChromaDB

### 4. Run the backend

```bash
uvicorn backend.main:app --reload --port 8000
```

### 5. Run the frontend

```bash
streamlit run frontend/app.py
```

### 6. Run prompt evaluation

```bash
python -m evaluation.prompt_eval
```

---

## Prompt A/B Evaluation

The evaluation module benchmarks both anomaly detection prompts across 5 test scenarios:

| Scenario | Expected |
|----------|----------|
| Normal login from known device | `NORMAL` |
| Identical scores across 5 attempts | `REPLAY_ATTACK` |
| Perfect score, first attempt, unknown device | `DEEPFAKE_INJECTION` |
| Gradually increasing scores over 8 attempts | `BRUTE_FORCE` |
| New device, normal score, known location | `NORMAL` (ambiguous) |

**Metrics compared:**
- Accuracy (correct attack type prediction)
- Average latency
- Average confidence score
- HITL escalation rate
- Average signals detected

Results are saved as JSON in `evaluation/results/`.

---

## Key Concepts Implemented

| Concept | Implementation |
|---------|---------------|
| Multi-agent orchestration | LangGraph `StateGraph` with typed state |
| Hierarchical agents | Supervisor routes before specialist agents run |
| Agentic RAG | RAG Agent queries ChromaDB dynamically per attack type |
| Human-in-the-Loop | `interrupt_before` + `update_state` + `resume` pattern |
| Prompt evaluation | A/B testing with scoring across curated scenarios |
| Context & state | `MonitoringState` TypedDict passed through all nodes |
| External APIs | MITRE ATT&CK summaries + NIST NVD CVE live data |
| Persistent memory | MemorySaver for graph checkpointing + SQLite for data |

---

## Requirements

fastapi
uvicorn
streamlit
langchain
langchain-groq
langgraph
chromadb
sentence-transformers
httpx
python-dotenv
pydantic
sqlite3

---

## Environment Variables

| Variable | Description |
|----------|-------------|
| `GROQ_API_KEY` | API key for Groq LLM (llama-3.1-8b-instant) |

---

## Notes

- The LLM used is `llama-3.1-8b-instant` via Groq for fast inference across all agents.
- ChromaDB persists embeddings to `chroma_db/` automatically on first ingest.
- Incident reports are saved as markdown files in `reports/`.
- The HITL flow uses LangGraph's `interrupt_before` mechanism — the pipeline state is checkpointed and resumed after operator input.
- Prompt B (Conservative) is recommended for production to minimize false positives; Prompt A (Sensitive) for high-security or red-team contexts.