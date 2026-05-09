import os
import json
import asyncio
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
from dotenv import load_dotenv

load_dotenv()

from backend.database import (
    init_db, insert_auth_event, get_recent_incidents,
    get_all_events, get_user_history
)
from backend.rag import ingest_all_knowledge_base

app = FastAPI(title="BiometricGuard API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

active_websockets: list[WebSocket] = []

@app.on_event("startup")
async def startup():
    init_db()
    ingest_all_knowledge_base()
    print("[API] BiometricGuard backend started.")

class AuthEventInput(BaseModel):
    user_id: str
    timestamp: str
    similarity_score: float
    attempt_number: int
    device_id: str
    location: str
    modality: str

class ChatInput(BaseModel):
    question: str

class HumanDecisionInput(BaseModel):
    thread_id: str
    action: str
    decided_by: Optional[str] = "operator"

async def broadcast(message: dict):
    for ws in active_websockets:
        try:
            await ws.send_json(message)
        except Exception:
            pass

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    active_websockets.append(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        active_websockets.remove(websocket)

@app.post("/analyze")
async def analyze_event(event: AuthEventInput):
    from backend.graph.monitoring_graph import run_monitoring_graph

    event_dict = event.model_dump()
    event_id = insert_auth_event(event_dict)
    event_dict["event_id"] = event_id

    await broadcast({"type": "event_received", "data": event_dict})

    try:
        result = await asyncio.to_thread(run_monitoring_graph, event_dict)
        await broadcast({"type": "analysis_complete", "data": result})
        return {"status": "ok", "result": result}
    except Exception as e:
        await broadcast({"type": "error", "data": str(e)})
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/analyze/batch")
async def analyze_batch(events: list[AuthEventInput]):
    results = []
    for event in events:
        event_dict = event.model_dump()
        event_id = insert_auth_event(event_dict)
        event_dict["event_id"] = event_id

        await broadcast({"type": "event_received", "data": event_dict})

        try:
            from backend.graph.monitoring_graph import run_monitoring_graph
            result = await asyncio.to_thread(run_monitoring_graph, event_dict)
            await broadcast({"type": "analysis_complete", "data": result})
            results.append(result)
        except Exception as e:
            results.append({"error": str(e), "event": event_dict})

    return {"status": "ok", "results": results}

@app.post("/hitl/decision")
async def submit_human_decision(decision: HumanDecisionInput):
    from backend.graph.monitoring_graph import resume_monitoring_graph

    try:
        result = await asyncio.to_thread(
            resume_monitoring_graph,
            decision.thread_id,
            decision.action,
            decision.decided_by
        )
        await broadcast({"type": "hitl_resolved", "data": result})
        return {"status": "ok", "result": result}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/chat")
async def chat(input: ChatInput):
    from backend.graph.assistant_graph import run_assistant_graph

    try:
        result = await asyncio.to_thread(run_assistant_graph, input.question)
        return {"status": "ok", "answer": result}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/events")
async def get_events(limit: int = 50):
    events = get_all_events(limit=limit)
    return {"status": "ok", "events": events}

@app.get("/incidents")
async def get_incidents(limit: int = 20):
    incidents = get_recent_incidents(limit=limit)
    return {"status": "ok", "incidents": incidents}

@app.get("/user/{user_id}/history")
async def get_history(user_id: str, limit: int = 10):
    history = get_user_history(user_id, limit=limit)
    return {"status": "ok", "history": history}

@app.get("/health")
async def health():
    return {"status": "ok", "service": "BiometricGuard"}