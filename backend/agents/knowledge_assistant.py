import os
from langchain_groq import ChatGroq
from langchain.schema import HumanMessage, SystemMessage
from backend.rag import query_knowledge_base, format_rag_results
from backend.tools.db_tools import query_past_incidents
from backend.tools.fetch_tools import search_nist_cves, fetch_mitre_attack_summary, format_cve_results
from dotenv import load_dotenv

load_dotenv()

llm = ChatGroq(
    model="llama3.2:latest",
    api_key=os.getenv("GROQ_API_KEY"),
    temperature=0.3
)

KNOWLEDGE_ASSISTANT_SYSTEM_PROMPT = """You are the Security Knowledge Assistant of BiometricGuard.

You are an expert in biometric authentication security, attack detection, and security operations.
You help security operators understand attack techniques, review past incidents, and get current threat intelligence.

You have access to:
- A knowledge base of biometric attack research, MITRE ATT&CK entries, NIST standards, and incident reports
- A database of past incidents detected by this system
- Live CVE data from NIST NVD

When answering:
- Be precise and technical but clear
- Reference specific sources when available
- For past incidents, present data in a structured readable format
- For attack technique questions, explain the mechanism, indicators, and countermeasures
- For live data questions, incorporate fresh CVE or MITRE data into your answer

Always end your answer with a SOURCES section listing what you used.
"""

QUESTION_CLASSIFIER_PROMPT = """You are a question classifier for a biometric security system.

Classify the following question into one or more of these categories:
- KNOWLEDGE: questions about attack techniques, biometric security concepts, standards, research
- INCIDENTS: questions about past detected incidents, attack history, user risk profiles
- LIVE_DATA: questions requiring current CVE data, latest threats, recent vulnerabilities
- GENERAL: general security advice, recommendations, best practices

Respond with only the category names separated by commas, nothing else.
Example: KNOWLEDGE,LIVE_DATA
"""

def classify_question(question: str) -> list:
    messages = [
        SystemMessage(content=QUESTION_CLASSIFIER_PROMPT),
        HumanMessage(content=question)
    ]
    response = llm.invoke(messages)
    categories = [c.strip().upper() for c in response.content.split(",")]
    print(f"[KnowledgeAssistant] Question categories: {categories}")
    return categories

def gather_knowledge_context(question: str, categories: list) -> str:
    context_parts = []

    if "KNOWLEDGE" in categories or "GENERAL" in categories:
        kb_results = query_knowledge_base(question, n_results=4)
        if kb_results:
            formatted = format_rag_results(kb_results)
            context_parts.append(f"=== KNOWLEDGE BASE ===\n{formatted}")
        else:
            context_parts.append("=== KNOWLEDGE BASE ===\nNo relevant entries found.")

    if "INCIDENTS" in categories:
        incidents = query_past_incidents(limit=10)
        if incidents:
            incident_lines = []
            for inc in incidents:
                incident_lines.append(
                    f"- [{inc['created_at']}] User={inc['user_id']} | "
                    f"Type={inc['anomaly_type']} | Verdict={inc['verdict']} | "
                    f"Action={inc['action_taken']} | By={inc['decided_by']}"
                )
            context_parts.append(
                f"=== PAST INCIDENTS ===\n" + "\n".join(incident_lines)
            )
        else:
            context_parts.append("=== PAST INCIDENTS ===\nNo past incidents recorded yet.")

    if "LIVE_DATA" in categories:
        keywords = extract_keywords_for_cve(question)
        cve_results = search_nist_cves(keywords, results_per_page=3)
        cve_formatted = format_cve_results(cve_results)
        context_parts.append(f"=== LIVE CVE DATA ===\n{cve_formatted}")

        attack_types = ["replay", "brute_force", "deepfake", "presentation_attack", "account_compromise"]
        for attack in attack_types:
            if attack.replace("_", " ") in question.lower() or attack in question.lower():
                mitre_summary = fetch_mitre_attack_summary(attack)
                context_parts.append(f"=== MITRE ATT&CK REFERENCE ===\n{mitre_summary}")
                break

    if not context_parts:
        kb_results = query_knowledge_base(question, n_results=3)
        formatted = format_rag_results(kb_results)
        context_parts.append(f"=== KNOWLEDGE BASE ===\n{formatted}")

    return "\n\n".join(context_parts)

def extract_keywords_for_cve(question: str) -> str:
    biometric_terms = [
        "biometric", "fingerprint", "face recognition", "iris", "liveness",
        "spoofing", "deepfake", "replay attack", "presentation attack",
        "authentication bypass", "brute force biometric"
    ]
    found = [term for term in biometric_terms if term in question.lower()]
    if found:
        return " ".join(found[:2])
    return "biometric authentication vulnerability"

def run_knowledge_assistant(question: str, conversation_history: list = None) -> str:
    if conversation_history is None:
        conversation_history = []

    categories = classify_question(question)
    context = gather_knowledge_context(question, categories)

    full_input = f"""Operator Question: {question}

Gathered Context:
{context}

Please provide a comprehensive, expert answer to the operator's question using the context above.
"""

    messages = [SystemMessage(content=KNOWLEDGE_ASSISTANT_SYSTEM_PROMPT)]

    for turn in conversation_history[-6:]:
        if turn["role"] == "user":
            messages.append(HumanMessage(content=turn["content"]))
        elif turn["role"] == "assistant":
            from langchain.schema import AIMessage
            messages.append(AIMessage(content=turn["content"]))

    messages.append(HumanMessage(content=full_input))

    response = llm.invoke(messages)
    answer = response.content

    print(f"[KnowledgeAssistant] Answer generated ({len(answer)} chars)")
    return answer