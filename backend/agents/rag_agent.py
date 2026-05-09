import os
from langchain_groq import ChatGroq
from langchain.schema import HumanMessage, SystemMessage
from backend.rag import query_knowledge_base, format_rag_results
from backend.tools.fetch_tools import fetch_mitre_attack_summary, format_cve_results, search_nist_cves
from dotenv import load_dotenv

load_dotenv()

llm = ChatGroq(
    model="llama3.2:latest",
    api_key=os.getenv("GROQ_API_KEY"),
    temperature=0.1
)

RAG_AGENT_SYSTEM_PROMPT = """You are the RAG Agent of BiometricGuard, a knowledge retrieval specialist.

Your role is to connect detected anomalies to documented attack knowledge from the knowledge base.

You will receive:
- The detected anomaly type and confidence level
- The suspicious signals observed
- Retrieved knowledge base chunks relevant to this attack type

Your job:
1. Synthesize the retrieved knowledge to provide context about this attack type
2. Match the observed signals to known attack signatures from the knowledge base
3. Reference standards and research where relevant (ISO 30107, NIST, MITRE ATT&CK)
4. Produce a clear knowledge context summary that will help the Decision Agent make its verdict

Respond in this exact format:
ATTACK_DEFINITION: <one to two sentence formal definition of this attack type>
KNOWN_SIGNATURES: <comma separated list of known behavioral signatures for this attack>
SEVERITY: <LOW, MEDIUM, HIGH, or CRITICAL>
SIGNAL_MATCH: <how well do the observed signals match the known signatures — one sentence>
KNOWLEDGE_SUMMARY: <two to three sentence synthesis of what the knowledge base says about this attack and how to respond>
SOURCES: <comma separated list of source document names used>
"""

ATTACK_TYPE_QUERIES = {
    "REPLAY_ATTACK": "replay attack biometric authentication identical scores behavioral signatures detection",
    "BRUTE_FORCE": "brute force hill climbing biometric authentication score progression attack detection",
    "DEEPFAKE_INJECTION": "deepfake synthetic biometric injection face spoofing liveness detection",
    "PRESENTATION_ATTACK": "presentation attack biometric spoofing artifact detection ISO 30107 liveness",
    "ACCOUNT_COMPROMISE": "account compromise biometric authentication anomaly unknown device location",
    "NORMAL": "legitimate biometric authentication normal patterns baseline"
}

def get_rag_query(anomaly_type: str, signals: list) -> str:
    base_query = ATTACK_TYPE_QUERIES.get(
        anomaly_type.upper(),
        f"{anomaly_type} biometric attack detection signatures"
    )
    if signals:
        signal_str = " ".join(signals[:3])
        return f"{base_query} {signal_str}"
    return base_query

def run_rag_agent(state: dict) -> dict:
    anomaly_type = state.get("anomaly_type", "NORMAL")
    confidence = state.get("anomaly_confidence", "LOW")
    signals = state.get("anomaly_signals", [])
    analysis = state.get("anomaly_analysis", "")

    rag_query = get_rag_query(anomaly_type, signals)
    print(f"[RAGAgent] Querying knowledge base: '{rag_query}'")

    kb_results = query_knowledge_base(rag_query, n_results=4)
    kb_formatted = format_rag_results(kb_results)

    mitre_summary = fetch_mitre_attack_summary(anomaly_type)

    cve_results = None
    cve_formatted = ""
    if anomaly_type in ["DEEPFAKE_INJECTION", "PRESENTATION_ATTACK", "REPLAY_ATTACK"]:
        cve_results = search_nist_cves(f"biometric {anomaly_type.lower().replace('_', ' ')}", results_per_page=2)
        cve_formatted = format_cve_results(cve_results)

    input_text = f"""
Detected Anomaly:
- Type: {anomaly_type}
- Confidence: {confidence}
- Signals Observed: {', '.join(signals) if signals else 'none'}
- Anomaly Analysis: {analysis}

Retrieved Knowledge Base Context:
{kb_formatted}

MITRE ATT&CK Reference:
{mitre_summary}
"""

    if cve_formatted:
        input_text += f"\nRelevant CVE Data:\n{cve_formatted}"

    messages = [
        SystemMessage(content=RAG_AGENT_SYSTEM_PROMPT),
        HumanMessage(content=input_text)
    ]

    response = llm.invoke(messages)
    content = response.content

    parsed = parse_rag_response(content)

    sources_used = list(set([r["metadata"].get("source", "unknown") for r in kb_results]))
    parsed["sources"] = sources_used if sources_used else parsed.get("sources", [])

    print(f"[RAGAgent] Severity={parsed['severity']} | Sources={parsed['sources']}")

    return {
        **state,
        "rag_attack_definition": parsed["attack_definition"],
        "rag_known_signatures": parsed["known_signatures"],
        "rag_severity": parsed["severity"],
        "rag_signal_match": parsed["signal_match"],
        "rag_knowledge_summary": parsed["knowledge_summary"],
        "rag_sources": parsed["sources"],
        "rag_raw_context": kb_formatted,
        "mitre_reference": mitre_summary
    }

def parse_rag_response(content: str) -> dict:
    result = {
        "attack_definition": "",
        "known_signatures": [],
        "severity": "MEDIUM",
        "signal_match": "",
        "knowledge_summary": "",
        "sources": []
    }

    for line in content.split("\n"):
        line = line.strip()
        if line.startswith("ATTACK_DEFINITION:"):
            result["attack_definition"] = line.replace("ATTACK_DEFINITION:", "").strip()
        elif line.startswith("KNOWN_SIGNATURES:"):
            sigs_str = line.replace("KNOWN_SIGNATURES:", "").strip()
            result["known_signatures"] = [s.strip() for s in sigs_str.split(",") if s.strip()]
        elif line.startswith("SEVERITY:"):
            result["severity"] = line.replace("SEVERITY:", "").strip()
        elif line.startswith("SIGNAL_MATCH:"):
            result["signal_match"] = line.replace("SIGNAL_MATCH:", "").strip()
        elif line.startswith("KNOWLEDGE_SUMMARY:"):
            result["knowledge_summary"] = line.replace("KNOWLEDGE_SUMMARY:", "").strip()
        elif line.startswith("SOURCES:"):
            sources_str = line.replace("SOURCES:", "").strip()
            result["sources"] = [s.strip() for s in sources_str.split(",") if s.strip()]

    return result