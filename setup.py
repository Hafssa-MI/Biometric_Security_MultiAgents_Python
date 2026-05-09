#!/usr/bin/env python3
"""
BiometricGuard Setup Script
Initializes the database and ingests the knowledge base into ChromaDB.
Run this once before starting the system: python setup.py
"""

import os
import sys
import json
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

def check_env():
    print("[Setup] Checking environment variables...")
    api_key = os.getenv("GROQ_API_KEY")
    if not api_key or api_key == "your_groq_api_key_here":
        print("[ERROR] GROQ_API_KEY is not set in your .env file.")
        print("        Copy .env.example to .env and add your Groq API key.")
        print("        Get a free key at: https://console.groq.com")
        sys.exit(1)
    print("[Setup] GROQ_API_KEY found.")

def check_directories():
    print("[Setup] Checking directory structure...")
    required_dirs = [
        Path("data/knowledge_base"),
        Path("data/simulation"),
        Path("backend/agents"),
        Path("backend/graph"),
        Path("backend/tools"),
        Path("frontend"),
        Path("evaluation"),
    ]
    for d in required_dirs:
        if not d.exists():
            print(f"[Setup] Creating directory: {d}")
            d.mkdir(parents=True, exist_ok=True)
        else:
            print(f"[Setup] OK: {d}")

    Path("reports").mkdir(exist_ok=True)
    print("[Setup] Reports directory ready.")

def check_knowledge_base():
    print("[Setup] Checking knowledge base files...")
    required_files = [
        Path("data/knowledge_base/attack_patterns.txt"),
        Path("data/knowledge_base/incident_reports.txt"),
        Path("data/knowledge_base/mitre_entries.txt"),
    ]
    missing = []
    for f in required_files:
        if not f.exists():
            missing.append(str(f))
            print(f"[Setup] MISSING: {f}")
        else:
            size = f.stat().st_size
            print(f"[Setup] OK: {f} ({size} bytes)")

    if missing:
        print(f"\n[ERROR] Missing knowledge base files: {missing}")
        print("        Please create these files before running setup.")
        sys.exit(1)

def check_simulation_data():
    print("[Setup] Checking simulation data...")
    sim_file = Path("data/simulation/auth_events.json")
    if not sim_file.exists():
        print(f"[ERROR] Missing simulation file: {sim_file}")
        sys.exit(1)

    with open(sim_file, "r") as f:
        events = json.load(f)

    print(f"[Setup] OK: {sim_file} ({len(events)} events loaded)")
    return events

def init_database():
    print("[Setup] Initializing SQLite database...")
    try:
        from backend.database import init_db
        init_db()
        print("[Setup] Database initialized successfully.")
    except Exception as e:
        print(f"[ERROR] Database initialization failed: {e}")
        sys.exit(1)

def init_knowledge_base():
    print("[Setup] Ingesting knowledge base into ChromaDB...")
    try:
        from backend.rag import ingest_all_knowledge_base, get_or_create_collection
        ingest_all_knowledge_base()
        collection = get_or_create_collection()
        count = collection.count()
        print(f"[Setup] ChromaDB collection ready. Total chunks: {count}")
    except Exception as e:
        print(f"[ERROR] Knowledge base ingestion failed: {e}")
        sys.exit(1)

def verify_rag():
    print("[Setup] Verifying RAG retrieval...")
    try:
        from backend.rag import query_knowledge_base
        results = query_knowledge_base("replay attack biometric", n_results=2)
        if results:
            print(f"[Setup] RAG verification OK. Retrieved {len(results)} chunks.")
            for r in results:
                source = r["metadata"].get("source", "unknown")
                preview = r["document"][:80].replace("\n", " ")
                print(f"         Source: {source} | Preview: {preview}...")
        else:
            print("[WARNING] RAG returned no results. Check knowledge base content.")
    except Exception as e:
        print(f"[ERROR] RAG verification failed: {e}")
        sys.exit(1)

def verify_groq():
    print("[Setup] Verifying Groq API connection...")
    try:
        from langchain_groq import ChatGroq
        from langchain.schema import HumanMessage
        llm = ChatGroq(
            model="llama-3.1-8b-instant",
            api_key=os.getenv("GROQ_API_KEY"),
            temperature=0.1
        )
        response = llm.invoke([HumanMessage(content="Reply with only: OK")])
        if response.content:
            print(f"[Setup] Groq API connection OK. Response: {response.content.strip()}")
        else:
            print("[WARNING] Groq API returned empty response.")
    except Exception as e:
        print(f"[ERROR] Groq API connection failed: {e}")
        print("        Check your GROQ_API_KEY and internet connection.")
        sys.exit(1)

def print_summary():
    print("\n" + "="*60)
    print("  BIOMETRICGUARD SETUP COMPLETE")
    print("="*60)
    print()
    print("  To start the system:")
    print()
    print("  1. Start the FastAPI backend:")
    print("     uvicorn backend.main:app --reload --port 8000")
    print()
    print("  2. Start the Streamlit frontend (new terminal):")
    print("     streamlit run frontend/app.py")
    print()
    print("  3. Open your browser:")
    print("     Frontend: http://localhost:8501")
    print("     API Docs: http://localhost:8000/docs")
    print()
    print("  Simulation data ready:")
    print("     data/simulation/auth_events.json")
    print()
    print("="*60)

def main():
    print()
    print("="*60)
    print("  BIOMETRICGUARD — SETUP")
    print("="*60)
    print()

    check_env()
    print()

    check_directories()
    print()

    check_knowledge_base()
    print()

    check_simulation_data()
    print()

    init_database()
    print()

    init_knowledge_base()
    print()

    verify_rag()
    print()

    verify_groq()
    print()

    print_summary()

if __name__ == "__main__":
    main()