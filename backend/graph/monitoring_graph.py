import os
import uuid
from typing import TypedDict, Any
from langgraph.graph import StateGraph, END
from langgraph.checkpoint.memory import MemorySaver
from dotenv import load_dotenv

load_dotenv()

from backend.agents.supervisor import run_supervisor
from backend.agents.anomaly_detector import run_anomaly_detector
from backend.agents.rag_agent import run_rag_agent
from backend.agents.decision_agent import run_decision_agent
from backend.agents.reporting_agent import run_reporting_agent

class MonitoringState(TypedDict):
    event: dict
    user_history: dict
    supervisor_assessment: str
    supervisor_reason: str
    routing: str
    anomaly_type: str
    anomaly_confidence: str
    anomaly_signals: list
    anomaly_analysis: str
    needs_human: bool
    prompt_version: str
    rag_attack_definition: str
    rag_known_signatures: list
    rag_severity: str
    rag_signal_match: str
    rag_knowledge_summary: str
    rag_sources: list
    rag_raw_context: str
    mitre_reference: str
    verdict: str
    risk_score: float
    action: str
    requires_human: bool
    explanation: str
    decision_summary: str
    human_decision: str
    decided_by: str
    report: str
    report_path: str
    report_id: int
    pipeline_complete: bool
    thread_id: str

memory = MemorySaver()

def supervisor_node(state: MonitoringState) -> MonitoringState:
    print("[Graph] Running Supervisor Node...")
    return run_supervisor(state)

def anomaly_detector_node(state: MonitoringState) -> MonitoringState:
    print("[Graph] Running Anomaly Detector Node...")
    prompt_version = state.get("prompt_version", "A")
    return run_anomaly_detector(state, prompt_version=prompt_version)

def rag_agent_node(state: MonitoringState) -> MonitoringState:
    print("[Graph] Running RAG Agent Node...")
    return run_rag_agent(state)

def decision_agent_node(state: MonitoringState) -> MonitoringState:
    print("[Graph] Running Decision Agent Node...")
    return run_decision_agent(state)

def reporting_agent_node(state: MonitoringState) -> MonitoringState:
    print("[Graph] Running Reporting Agent Node...")
    return run_reporting_agent(state)

def clear_event_node(state: MonitoringState) -> MonitoringState:
    print("[Graph] Event cleared by Supervisor. Logging and ending.")
    event = state["event"]
    return {
        **state,
        "verdict": "LEGITIMATE",
        "risk_score": 0.0,
        "action": "LOG_AND_MONITOR",
        "requires_human": False,
        "explanation": "Event cleared by Supervisor as legitimate.",
        "decision_summary": "No anomalies detected.",
        "decided_by": "system",
        "pipeline_complete": True
    }

def human_review_node(state: MonitoringState) -> MonitoringState:
    print("[Graph] HITL interrupt — waiting for human decision...")
    from langgraph.errors import NodeInterrupt
    raise NodeInterrupt(
        f"Human review required for user {state['event']['user_id']}. "
        f"Verdict: {state.get('verdict')} | Action: {state.get('action')} | "
        f"Risk: {state.get('risk_score')} | Summary: {state.get('decision_summary')}"
    )

def route_after_supervisor(state: MonitoringState) -> str:
    routing = state.get("routing", "INVESTIGATE")
    if routing == "CLEAR":
        return "clear_event"
    return "anomaly_detector"

def route_after_decision(state: MonitoringState) -> str:
    requires_human = state.get("requires_human", False)
    if requires_human:
        return "human_review"
    return "reporting_agent"

def build_monitoring_graph() -> StateGraph:
    graph = StateGraph(MonitoringState)

    graph.add_node("supervisor", supervisor_node)
    graph.add_node("anomaly_detector", anomaly_detector_node)
    graph.add_node("rag_agent", rag_agent_node)
    graph.add_node("decision_agent", decision_agent_node)
    graph.add_node("human_review", human_review_node)
    graph.add_node("reporting_agent", reporting_agent_node)
    graph.add_node("clear_event", clear_event_node)

    graph.set_entry_point("supervisor")

    graph.add_conditional_edges(
        "supervisor",
        route_after_supervisor,
        {
            "clear_event": "clear_event",
            "anomaly_detector": "anomaly_detector"
        }
    )

    graph.add_edge("anomaly_detector", "rag_agent")
    graph.add_edge("rag_agent", "decision_agent")

    graph.add_conditional_edges(
        "decision_agent",
        route_after_decision,
        {
            "human_review": "human_review",
            "reporting_agent": "reporting_agent"
        }
    )

    graph.add_edge("human_review", "reporting_agent")
    graph.add_edge("reporting_agent", END)
    graph.add_edge("clear_event", END)

    return graph

monitoring_graph = build_monitoring_graph().compile(
    checkpointer=memory,
    interrupt_before=["human_review"]
)

def run_monitoring_graph(event: dict, prompt_version: str = "A") -> dict:
    thread_id = str(uuid.uuid4())
    config = {"configurable": {"thread_id": thread_id}}

    initial_state = MonitoringState(
        event=event,
        user_history={},
        supervisor_assessment="",
        supervisor_reason="",
        routing="",
        anomaly_type="",
        anomaly_confidence="",
        anomaly_signals=[],
        anomaly_analysis="",
        needs_human=False,
        prompt_version=prompt_version,
        rag_attack_definition="",
        rag_known_signatures=[],
        rag_severity="",
        rag_signal_match="",
        rag_knowledge_summary="",
        rag_sources=[],
        rag_raw_context="",
        mitre_reference="",
        verdict="",
        risk_score=0.0,
        action="",
        requires_human=False,
        explanation="",
        decision_summary="",
        human_decision="",
        decided_by="system",
        report="",
        report_path="",
        report_id=0,
        pipeline_complete=False,
        thread_id=thread_id
    )

    result = monitoring_graph.invoke(initial_state, config=config)

    current_state = monitoring_graph.get_state(config)
    next_nodes = current_state.next

    if next_nodes and "human_review" in next_nodes:
        print(f"[Graph] Paused for HITL. Thread ID: {thread_id}")
        return {
            "status": "awaiting_human",
            "thread_id": thread_id,
            "event": event,
            "verdict": result.get("verdict"),
            "risk_score": result.get("risk_score"),
            "action": result.get("action"),
            "explanation": result.get("explanation"),
            "decision_summary": result.get("decision_summary"),
            "anomaly_type": result.get("anomaly_type"),
            "anomaly_confidence": result.get("anomaly_confidence"),
            "rag_knowledge_summary": result.get("rag_knowledge_summary"),
            "mitre_reference": result.get("mitre_reference")
        }

    return {
        "status": "complete",
        "thread_id": thread_id,
        "verdict": result.get("verdict"),
        "risk_score": result.get("risk_score"),
        "action": result.get("action"),
        "explanation": result.get("explanation"),
        "decision_summary": result.get("decision_summary"),
        "report": result.get("report"),
        "report_path": result.get("report_path"),
        "pipeline_complete": result.get("pipeline_complete", False)
    }

def resume_monitoring_graph(thread_id: str, human_action: str, decided_by: str = "operator") -> dict:
    config = {"configurable": {"thread_id": thread_id}}

    current_state = monitoring_graph.get_state(config)

    updated_values = {
        "human_decision": human_action,
        "decided_by": decided_by,
        "action": human_action
    }

    monitoring_graph.update_state(config, updated_values)

    result = monitoring_graph.invoke(None, config=config)

    return {
        "status": "complete",
        "thread_id": thread_id,
        "verdict": result.get("verdict"),
        "risk_score": result.get("risk_score"),
        "action": result.get("action"),
        "decided_by": decided_by,
        "explanation": result.get("explanation"),
        "report": result.get("report"),
        "pipeline_complete": result.get("pipeline_complete", False)
    }