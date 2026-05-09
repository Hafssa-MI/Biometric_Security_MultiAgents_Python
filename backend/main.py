import os
import json
from datetime import datetime
from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
from dotenv import load_dotenv

load_dotenv()

from backend.database import init_db, insert_auth_event, get_all_events, get_recent_incidents
from backend.rag import ingest_all_knowledge_base
from backend.graph.monitoring_graph import run_monitoring_graph, resume_monitoring_graph
from backend.graph.assistant_graph import run_assistant_graph, reset_conversation

app = FastAPI(
    title="BiometricGuard API",
    description="Multi-agent biometric authentication security system powered by LangGraph",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ─── Startup ────────────────────────────────────────────────────────────────

@app.on_event("startup")
def startup_event():
    print("[API] Initializing database...")
    init_db()
    print("[API] Ingesting knowledge base...")
    ingest_all_knowledge_base()
    print("[API] BiometricGuard API ready.")

# ─── Models ─────────────────────────────────────────────────────────────────

class AuthEvent(BaseModel):
    user_id: str
    timestamp: Optional[str] = None
    similarity_score: float
    attempt_number: int
    device_id: str
    location: str
    modality: str = "face"
    prompt_version: Optional[str] = "A"

class HumanDecision(BaseModel):
    thread_id: str
    action: str        # e.g. BLOCK_IMMEDIATELY, LOG_AND_MONITOR, LOCK_PENDING_REVIEW
    decided_by: str = "operator"

class AssistantQuestion(BaseModel):
    question: str
    session_id: Optional[str] = None

class ResetSession(BaseModel):
    session_id: str

# ─── Health ─────────────────────────────────────────────────────────────────

@app.get("/health")
def health_check():
    return {"status": "ok", "timestamp": datetime.utcnow().isoformat()}

# ─── Authentication Pipeline ────────────────────────────────────────────────

@app.post("/analyze")
def analyze_event(auth_event: AuthEvent):
    """
    Submit a biometric authentication event to the full multi-agent pipeline.
    Returns either a complete result or awaiting_human status with thread_id for HITL.
    """
    event = auth_event.dict()
    if not event.get("timestamp"):
        event["timestamp"] = datetime.utcnow().isoformat()

    prompt_version = event.pop("prompt_version", "A")

    try:
        event_id = insert_auth_event(event)
        event["event_id"] = event_id
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to store event: {str(e)}")

    try:
        result = run_monitoring_graph(event, prompt_version=prompt_version)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Pipeline error: {str(e)}")

    return result

@app.post("/human-decision")
def submit_human_decision(decision: HumanDecision):
    """
    Resume a paused HITL pipeline with the operator's decision.
    """
    if decision.action not in ["LOG_AND_MONITOR", "SEND_ALERT", "LOCK_PENDING_REVIEW", "BLOCK_IMMEDIATELY"]:
        raise HTTPException(
            status_code=400,
            detail="Invalid action. Must be one of: LOG_AND_MONITOR, SEND_ALERT, LOCK_PENDING_REVIEW, BLOCK_IMMEDIATELY"
        )

    try:
        result = resume_monitoring_graph(
            thread_id=decision.thread_id,
            human_action=decision.action,
            decided_by=decision.decided_by
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Resume error: {str(e)}")

    return result

# ─── Knowledge Assistant ─────────────────────────────────────────────────────

@app.post("/assistant")
def ask_assistant(payload: AssistantQuestion):
    """
    Ask the RAG-powered knowledge assistant a security question.
    Supports multi-turn conversation via session_id.
    """
    try:
        answer = run_assistant_graph(
            question=payload.question,
            session_id=payload.session_id
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Assistant error: {str(e)}")

    return {"answer": answer, "session_id": payload.session_id}

@app.post("/assistant/reset")
def reset_assistant_session(payload: ResetSession):
    """Reset the conversation history for a given session."""
    reset_conversation(payload.session_id)
    return {"status": "reset", "session_id": payload.session_id}

# ─── Data Endpoints ──────────────────────────────────────────────────────────

@app.get("/events")
def get_events(limit: int = 50):
    """Fetch recent authentication events from the database."""
    try:
        events = get_all_events(limit=limit)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    return {"events": events, "count": len(events)}

@app.get("/incidents")
def get_incidents(limit: int = 20):
    """Fetch recent incident reports from the database."""
    try:
        incidents = get_recent_incidents(limit=limit)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    return {"incidents": incidents, "count": len(incidents)}

# ─── Prompt Evaluation Trigger ───────────────────────────────────────────────

@app.post("/evaluate-prompts")
def trigger_prompt_evaluation(background_tasks: BackgroundTasks):
    """
    Trigger A/B prompt evaluation in the background.
    Results will be saved to evaluation/results/.
    """
    from evaluation.prompt_eval import run_evaluation
    background_tasks.add_task(run_evaluation)
    return {"status": "evaluation started", "message": "Check evaluation/results/ for output."}