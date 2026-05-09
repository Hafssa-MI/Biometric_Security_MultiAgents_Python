import streamlit as st
import requests
import json
import time
from datetime import datetime
from pathlib import Path

API_BASE = "http://localhost:8000"

st.set_page_config(
    page_title="BiometricGuard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
<style>
    .verdict-legitimate { color: #00c853; font-weight: bold; }
    .verdict-suspicious { color: #ff9100; font-weight: bold; }
    .verdict-confirmed { color: #ff1744; font-weight: bold; }
    .risk-high { background-color: #ff1744; color: white; padding: 2px 8px; border-radius: 4px; }
    .risk-medium { background-color: #ff9100; color: white; padding: 2px 8px; border-radius: 4px; }
    .risk-low { background-color: #00c853; color: white; padding: 2px 8px; border-radius: 4px; }
    .hitl-panel { border: 2px solid #ff9100; border-radius: 8px; padding: 16px; margin: 8px 0; }
    .agent-step { border-left: 3px solid #1976d2; padding-left: 12px; margin: 4px 0; }
</style>
""", unsafe_allow_html=True)

if "chat_history" not in st.session_state:
    st.session_state.chat_history = []
if "pending_hitl" not in st.session_state:
    st.session_state.pending_hitl = []
if "analysis_results" not in st.session_state:
    st.session_state.analysis_results = []
if "session_id" not in st.session_state:
    st.session_state.session_id = f"session_{int(time.time())}"

def api_post(endpoint: str, data: dict) -> dict:
    try:
        response = requests.post(f"{API_BASE}{endpoint}", json=data, timeout=120)
        return response.json()
    except requests.exceptions.ConnectionError:
        return {"error": "Cannot connect to backend. Is the FastAPI server running?"}
    except Exception as e:
        return {"error": str(e)}

def api_get(endpoint: str) -> dict:
    try:
        response = requests.get(f"{API_BASE}{endpoint}", timeout=30)
        return response.json()
    except requests.exceptions.ConnectionError:
        return {"error": "Cannot connect to backend."}
    except Exception as e:
        return {"error": str(e)}

def render_verdict_badge(verdict: str) -> str:
    if verdict == "LEGITIMATE":
        return f'<span class="verdict-legitimate">✅ {verdict}</span>'
    elif verdict == "SUSPICIOUS":
        return f'<span class="verdict-suspicious">⚠️ {verdict}</span>'
    elif verdict == "CONFIRMED_ATTACK":
        return f'<span class="verdict-confirmed">🚨 {verdict}</span>'
    return verdict

def render_risk_badge(risk_score: float) -> str:
    if risk_score is None:
        return "N/A"
    if risk_score >= 7:
        return f'<span class="risk-high">🔴 {risk_score}/10</span>'
    elif risk_score >= 4:
        return f'<span class="risk-medium">🟠 {risk_score}/10</span>'
    return f'<span class="risk-low">🟢 {risk_score}/10</span>'

def load_simulation_events() -> list:
    sim_path = Path("data/simulation/auth_events.json")
    if sim_path.exists():
        with open(sim_path, "r") as f:
            return json.load(f)
    return []

def render_sidebar():
    st.sidebar.image("https://img.icons8.com/color/96/fingerprint.png", width=64)
    st.sidebar.title("BiometricGuard")
    st.sidebar.caption("Multi-Agent Security System")
    st.sidebar.divider()

    try:
        health = api_get("/health")
        if "error" not in health:
            st.sidebar.success("🟢 Backend Online")
        else:
            st.sidebar.error("🔴 Backend Offline")
    except Exception:
        st.sidebar.error("🔴 Backend Offline")

    st.sidebar.divider()
    page = st.sidebar.radio(
        "Navigation",
        ["🔍 Monitor & Analyze", "👤 Human Review (HITL)", "📊 Dashboard", "💬 Security Assistant"],
        label_visibility="collapsed"
    )
    st.sidebar.divider()

    if st.session_state.pending_hitl:
        st.sidebar.warning(f"⚠️ {len(st.session_state.pending_hitl)} case(s) awaiting review")

    return page

def render_monitor_page():
    st.title("🔍 Authentication Monitor")
    st.caption("Analyze biometric authentication events through the multi-agent pipeline")

    tab1, tab2 = st.tabs(["Manual Event Entry", "Simulation Dataset"])

    with tab1:
        st.subheader("Submit Authentication Event")
        col1, col2 = st.columns(2)

        with col1:
            user_id = st.text_input("User ID", value="user_test_001")
            similarity_score = st.slider("Similarity Score", 0.0, 1.0, 0.87, 0.01)
            attempt_number = st.number_input("Attempt Number", min_value=1, max_value=20, value=1)
            modality = st.selectbox("Modality", ["face", "fingerprint", "iris"])

        with col2:
            timestamp = st.text_input("Timestamp (UTC)", value=datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"))
            device_id = st.text_input("Device ID", value="device_test_001")
            location = st.text_input("Location", value="Paris, France")
            prompt_version = st.radio("Prompt Version", ["A (Sensitive)", "B (Conservative)"], horizontal=True)

        if st.button("🚀 Analyze Event", type="primary", use_container_width=True):
            event_data = {
                "user_id": user_id,
                "timestamp": timestamp,
                "similarity_score": similarity_score,
                "attempt_number": attempt_number,
                "device_id": device_id,
                "location": location,
                "modality": modality
            }
            pv = "A" if "A" in prompt_version else "B"

            with st.spinner("🤖 Running multi-agent pipeline..."):
                result = api_post("/analyze", event_data)

            if "error" in result:
                st.error(f"Error: {result['error']}")
            else:
                render_analysis_result(result.get("result", result), event_data)

    with tab2:
        st.subheader("Simulation Dataset")
        events = load_simulation_events()

        if not events:
            st.warning("No simulation data found at data/simulation/auth_events.json")
            return

        st.info(f"📁 {len(events)} events loaded from simulation dataset")

        attack_filter = st.multiselect(
            "Filter by attack type",
            ["All", "Normal Users", "Replay Attack", "Deepfake Injection", "Brute Force", "Presentation Attack", "Account Compromise"],
            default=["All"]
        )

        filtered_events = events
        if "All" not in attack_filter:
            filter_map = {
                "Normal Users": lambda e: "replay" not in e["user_id"] and "deepfake" not in e["user_id"]
                    and "bruteforce" not in e["user_id"] and "presentation" not in e["user_id"]
                    and "compromise" not in e["user_id"],
                "Replay Attack": lambda e: "replay" in e["user_id"],
                "Deepfake Injection": lambda e: "deepfake" in e["user_id"],
                "Brute Force": lambda e: "bruteforce" in e["user_id"],
                "Presentation Attack": lambda e: "presentation" in e["user_id"],
                "Account Compromise": lambda e: "compromise" in e["user_id"]
            }
            filtered_events = [
                e for e in events
                if any(filter_map[f](e) for f in attack_filter if f in filter_map)
            ]

        st.dataframe(
            filtered_events,
            use_container_width=True,
            column_config={
                "similarity_score": st.column_config.ProgressColumn("Score", min_value=0, max_value=1),
                "attempt_number": st.column_config.NumberColumn("Attempt #")
            }
        )

        col1, col2 = st.columns(2)
        with col1:
            selected_index = st.number_input("Select event index to analyze", 0, len(filtered_events)-1, 0)
        with col2:
            pv_sim = st.radio("Prompt Version", ["A (Sensitive)", "B (Conservative)"], horizontal=True, key="pv_sim")

        if st.button("🚀 Analyze Selected Event", use_container_width=True):
            selected_event = filtered_events[selected_index]
            with st.spinner("🤖 Running multi-agent pipeline..."):
                result = api_post("/analyze", selected_event)

            if "error" in result:
                st.error(f"Error: {result['error']}")
            else:
                render_analysis_result(result.get("result", result), selected_event)

        st.divider()
        if st.button("⚡ Run All Events (Batch)", use_container_width=True):
            progress = st.progress(0)
            status = st.empty()
            results = []
            for i, event in enumerate(filtered_events):
                status.text(f"Processing event {i+1}/{len(filtered_events)}: {event['user_id']}")
                result = api_post("/analyze", event)
                results.append(result)
                progress.progress((i+1)/len(filtered_events))
                time.sleep(0.5)
            status.text("✅ Batch processing complete")
            st.session_state.analysis_results = results
            st.success(f"Processed {len(results)} events. Check the Dashboard tab.")

def render_analysis_result(result: dict, event: dict):
    st.divider()
    st.subheader("🤖 Agent Pipeline Result")

    if result.get("status") == "awaiting_human":
        st.warning("⚠️ This event requires human review before a final decision can be made.")
        hitl_case = {**result, "event": event}
        if hitl_case not in st.session_state.pending_hitl:
            st.session_state.pending_hitl.append(hitl_case)
        st.info("➡️ Go to **Human Review (HITL)** tab to review and decide.")

    col1, col2, col3 = st.columns(3)
    with col1:
        verdict = result.get("verdict", "N/A")
        st.markdown(f"**Verdict:** {render_verdict_badge(verdict)}", unsafe_allow_html=True)
    with col2:
        risk = result.get("risk_score", 0)
        st.markdown(f"**Risk Score:** {render_risk_badge(risk)}", unsafe_allow_html=True)
    with col3:
        action = result.get("action", "N/A")
        st.metric("Action", action)

    with st.expander("📋 Full Agent Analysis", expanded=True):
        col1, col2 = st.columns(2)
        with col1:
            st.markdown("**Anomaly Type:**")
            st.code(result.get("anomaly_type", "N/A"))
            st.markdown("**Confidence:**")
            st.code(result.get("anomaly_confidence", "N/A"))
        with col2:
            st.markdown("**RAG Severity:**")
            st.code(result.get("rag_severity", "N/A"))
            st.markdown("**Status:**")
            st.code(result.get("status", "N/A"))

        st.markdown("**Decision Explanation:**")
        st.info(result.get("explanation", "No explanation available."))

        if result.get("rag_knowledge_summary"):
            st.markdown("**Knowledge Base Context:**")
            st.success(result.get("rag_knowledge_summary"))

        if result.get("mitre_reference"):
            st.markdown("**MITRE ATT&CK Reference:**")
            st.code(result.get("mitre_reference"))

        if result.get("report"):
            st.markdown("**Incident Report:**")
            st.text_area("Full Report", result.get("report"), height=200)

def render_hitl_page():
    st.title("👤 Human Review — HITL")
    st.caption("Cases requiring human operator decision before the pipeline can continue")

    if not st.session_state.pending_hitl:
        st.info("✅ No cases currently awaiting human review.")
        st.caption("Cases appear here when the Decision Agent recommends blocking or has medium/low confidence.")
        return

    st.warning(f"⚠️ {len(st.session_state.pending_hitl)} case(s) awaiting your decision")

    for i, case in enumerate(st.session_state.pending_hitl):
        with st.container():
            st.markdown(f'<div class="hitl-panel">', unsafe_allow_html=True)
            st.subheader(f"Case #{i+1} — {case['event']['user_id']}")

            col1, col2, col3 = st.columns(3)
            with col1:
                st.metric("Verdict", case.get("verdict", "N/A"))
            with col2:
                st.metric("Risk Score", f"{case.get('risk_score', 0)}/10")
            with col3:
                st.metric("Recommended Action", case.get("action", "N/A"))

            with st.expander("📄 Event Details"):
                event = case["event"]
                col1, col2 = st.columns(2)
                with col1:
                    st.write(f"**User ID:** {event['user_id']}")
                    st.write(f"**Timestamp:** {event['timestamp']}")
                    st.write(f"**Score:** {event['similarity_score']}")
                    st.write(f"**Attempt #:** {event['attempt_number']}")
                with col2:
                    st.write(f"**Device:** {event['device_id']}")
                    st.write(f"**Location:** {event['location']}")
                    st.write(f"**Modality:** {event['modality']}")

            with st.expander("🤖 Agent Reasoning"):
                st.write("**Anomaly Type:**", case.get("anomaly_type", "N/A"))
                st.write("**Confidence:**", case.get("anomaly_confidence", "N/A"))
                st.info(case.get("explanation", "No explanation available."))
                if case.get("rag_knowledge_summary"):
                    st.success(case.get("rag_knowledge_summary"))
                if case.get("mitre_reference"):
                    st.code(case.get("mitre_reference"))

            st.markdown("**Your Decision:**")
            col1, col2 = st.columns(2)
            with col1:
                operator_name = st.text_input("Operator Name", value="Admin_Operator", key=f"op_{i}")
            with col2:
                human_action = st.selectbox(
                    "Action",
                    ["LOCK_PENDING_REVIEW", "BLOCK_IMMEDIATELY", "SEND_ALERT", "LOG_AND_MONITOR"],
                    key=f"action_{i}"
                )

            col1, col2, col3 = st.columns(3)
            with col1:
                if st.button("✅ Confirm Decision", key=f"confirm_{i}", type="primary"):
                    with st.spinner("Submitting decision and resuming pipeline..."):
                        decision_data = {
                            "thread_id": case.get("thread_id"),
                            "action": human_action,
                            "decided_by": operator_name
                        }
                        result = api_post("/hitl/decision", decision_data)

                    if "error" in result:
                        st.error(f"Error: {result['error']}")
                    else:
                        st.success("✅ Decision submitted. Pipeline resumed.")
                        st.session_state.pending_hitl.pop(i)
                        st.rerun()

            with col2:
                if st.button("❌ Mark False Positive", key=f"fp_{i}"):
                    with st.spinner("Marking as false positive..."):
                        decision_data = {
                            "thread_id": case.get("thread_id"),
                            "action": "LOG_AND_MONITOR",
                            "decided_by": f"{operator_name} (FALSE_POSITIVE)"
                        }
                        result = api_post("/hitl/decision", decision_data)

                    if "error" in result:
                        st.error(f"Error: {result['error']}")
                    else:
                        st.success("✅ Marked as false positive.")
                        st.session_state.pending_hitl.pop(i)
                        st.rerun()

            with col3:
                if st.button("🗑️ Dismiss", key=f"dismiss_{i}"):
                    st.session_state.pending_hitl.pop(i)
                    st.rerun()

            st.markdown('</div>', unsafe_allow_html=True)
            st.divider()

def render_dashboard_page():
    st.title("📊 Security Dashboard")
    st.caption("Overview of authentication events and detected incidents")

    if st.button("🔄 Refresh Data"):
        st.rerun()

    events_resp = api_get("/events?limit=100")
    incidents_resp = api_get("/incidents?limit=50")

    if "error" in events_resp:
        st.error(f"Cannot load events: {events_resp['error']}")
        return

    events = events_resp.get("events", [])
    incidents = incidents_resp.get("incidents", [])

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Total Events", len(events))
    with col2:
        legitimate = len([e for e in events if e.get("verdict") == "LEGITIMATE"])
        st.metric("Legitimate", legitimate, delta=None)
    with col3:
        suspicious = len([e for e in events if e.get("verdict") == "SUSPICIOUS"])
        st.metric("Suspicious", suspicious)
    with col4:
        attacks = len([e for e in events if e.get("verdict") == "CONFIRMED_ATTACK"])
        st.metric("Confirmed Attacks", attacks)

    st.divider()

    tab1, tab2 = st.tabs(["Authentication Events", "Incident Reports"])

    with tab1:
        if events:
            st.subheader("Recent Authentication Events")
            display_events = []
            for e in events:
                display_events.append({
                    "User ID": e.get("user_id"),
                    "Timestamp": e.get("timestamp"),
                    "Score": e.get("similarity_score"),
                    "Attempt": e.get("attempt_number"),
                    "Device": e.get("device_id"),
                    "Location": e.get("location"),
                    "Modality": e.get("modality"),
                    "Verdict": e.get("verdict", "pending"),
                    "Risk": e.get("risk_score", 0)
                })
            st.dataframe(display_events, use_container_width=True)
        else:
            st.info("No events recorded yet. Submit events from the Monitor tab.")

    with tab2:
        if incidents:
            st.subheader("Incident Reports")
            for inc in incidents:
                verdict = inc.get("verdict", "N/A")
                color = "🔴" if verdict == "CONFIRMED_ATTACK" else "🟠" if verdict == "SUSPICIOUS" else "🟢"
                with st.expander(f"{color} [{inc.get('created_at', '')[:19]}] User: {inc.get('user_id')} — {inc.get('anomaly_type', 'N/A')}"):
                    col1, col2, col3 = st.columns(3)
                    with col1:
                        st.write(f"**Verdict:** {verdict}")
                        st.write(f"**Risk Score:** {inc.get('risk_score', 0)}/10")
                    with col2:
                        st.write(f"**Action:** {inc.get('action_taken', 'N/A')}")
                        st.write(f"**Decided By:** {inc.get('decided_by', 'system')}")
                    with col3:
                        st.write(f"**Anomaly Type:** {inc.get('anomaly_type', 'N/A')}")

                    if inc.get("reasoning"):
                        st.markdown("**Reasoning:**")
                        st.info(inc.get("reasoning"))

                    if inc.get("full_report"):
                        st.markdown("**Full Report:**")
                        st.text_area("", inc.get("full_report"), height=150, key=f"report_{inc['id']}")
        else:
            st.info("No incidents recorded yet.")

def render_assistant_page():
    st.title("💬 Security Knowledge Assistant")
    st.caption("Ask questions about attack techniques, past incidents, or get threat intelligence")

    for msg in st.session_state.chat_history:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])

    examples = [
        "What is a replay attack in biometric systems?",
        "How do I detect a hill-climbing brute force attack?",
        "Show me recent incidents detected by the system",
        "What does MITRE ATT&CK say about credential theft?",
        "What are the ISO 30107-3 liveness detection requirements?",
        "What CVEs exist for biometric authentication vulnerabilities?"
    ]

    with st.expander("💡 Example questions"):
        cols = st.columns(2)
        for i, example in enumerate(examples):
            with cols[i % 2]:
                if st.button(example, key=f"ex_{i}", use_container_width=True):
                    st.session_state.chat_history.append({"role": "user", "content": example})
                    with st.spinner("🤖 Thinking..."):
                        result = api_post("/chat", {"question": example})
                    answer = result.get("answer", "Error getting response.")
                    st.session_state.chat_history.append({"role": "assistant", "content": answer})
                    st.rerun()

    if prompt := st.chat_input("Ask about biometric security..."):
        st.session_state.chat_history.append({"role": "user", "content": prompt})
        with st.chat_message("user"):
            st.markdown(prompt)

        with st.chat_message("assistant"):
            with st.spinner("🤖 Consulting knowledge base..."):
                result = api_post("/chat", {"question": prompt})
            answer = result.get("answer", "I could not generate a response. Check backend connection.")
            st.markdown(answer)

        st.session_state.chat_history.append({"role": "assistant", "content": answer})

    if st.session_state.chat_history:
        if st.button("🗑️ Clear Chat History"):
            st.session_state.chat_history = []
            st.rerun()

def main():
    page = render_sidebar()

    if "Monitor" in page:
        render_monitor_page()
    elif "Human Review" in page:
        render_hitl_page()
    elif "Dashboard" in page:
        render_dashboard_page()
    elif "Assistant" in page:
        render_assistant_page()

if __name__ == "__main__":
    main()