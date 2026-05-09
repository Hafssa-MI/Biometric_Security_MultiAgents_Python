import os
import uuid
from typing import TypedDict, Optional
from langgraph.graph import StateGraph, END
from langgraph.checkpoint.memory import MemorySaver
from dotenv import load_dotenv

load_dotenv()

from backend.agents.knowledge_assistant import run_knowledge_assistant

class AssistantState(TypedDict):
    question: str
    conversation_history: list
    answer: str
    thread_id: str
    complete: bool

memory = MemorySaver()

def knowledge_assistant_node(state: AssistantState) -> AssistantState:
    print("[AssistantGraph] Running Knowledge Assistant Node...")
    question = state["question"]
    conversation_history = state.get("conversation_history", [])

    answer = run_knowledge_assistant(question, conversation_history)

    updated_history = conversation_history + [
        {"role": "user", "content": question},
        {"role": "assistant", "content": answer}
    ]

    return {
        **state,
        "answer": answer,
        "conversation_history": updated_history,
        "complete": True
    }

def build_assistant_graph() -> StateGraph:
    graph = StateGraph(AssistantState)

    graph.add_node("knowledge_assistant", knowledge_assistant_node)

    graph.set_entry_point("knowledge_assistant")
    graph.add_edge("knowledge_assistant", END)

    return graph

assistant_graph = build_assistant_graph().compile(checkpointer=memory)

conversation_histories: dict = {}

def run_assistant_graph(question: str, session_id: Optional[str] = None) -> str:
    if session_id is None:
        session_id = str(uuid.uuid4())

    config = {"configurable": {"thread_id": session_id}}

    history = conversation_histories.get(session_id, [])

    initial_state = AssistantState(
        question=question,
        conversation_history=history,
        answer="",
        thread_id=session_id,
        complete=False
    )

    result = assistant_graph.invoke(initial_state, config=config)

    conversation_histories[session_id] = result.get("conversation_history", [])

    answer = result.get("answer", "I could not generate an answer.")
    print(f"[AssistantGraph] Answer generated for session {session_id}")

    return answer

def reset_conversation(session_id: str):
    if session_id in conversation_histories:
        del conversation_histories[session_id]
        print(f"[AssistantGraph] Conversation reset for session {session_id}")