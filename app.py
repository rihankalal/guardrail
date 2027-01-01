import os

import requests
import streamlit as st

API_URL = os.getenv("API_URL", "http://127.0.0.1:8000")

st.set_page_config(page_title="GuardRail RAG", page_icon="🛡️", layout="centered")

st.markdown("""
<style>
.main-header {
    text-align: center;
    padding: 1rem 0 0.5rem 0;
}
.main-header h1 {
    font-size: 2.2rem;
    margin-bottom: 0;
}
.main-header p {
    color: #888;
    font-size: 0.95rem;
}
.badge {
    display: inline-block;
    padding: 0.2rem 0.65rem;
    border-radius: 12px;
    font-size: 0.78rem;
    font-weight: 600;
    margin-right: 0.4rem;
}
.badge-role {
    background: rgba(99, 102, 241, 0.15);
    color: #818cf8;
    border: 1px solid rgba(99, 102, 241, 0.4);
}
.badge-source {
    background: rgba(148, 163, 184, 0.15);
    color: #64748b;
    border: 1px solid rgba(148, 163, 184, 0.3);
}
.badge-redacted {
    background: rgba(234, 179, 8, 0.15);
    color: #eab308;
    border: 1px solid rgba(234, 179, 8, 0.4);
}
.badge-clean {
    background: rgba(34, 197, 94, 0.15);
    color: #22c55e;
    border: 1px solid rgba(34, 197, 94, 0.4);
}
.badge-passed {
    background: rgba(34, 197, 94, 0.15);
    color: #22c55e;
    border: 1px solid rgba(34, 197, 94, 0.4);
}
.badge-flagged {
    background: rgba(239, 68, 68, 0.15);
    color: #ef4444;
    border: 1px solid rgba(239, 68, 68, 0.4);
}
.meta-row {
    margin-top: 0.5rem;
    padding-top: 0.5rem;
    border-top: 1px solid rgba(255,255,255,0.08);
}
.blocked-box {
    background: rgba(239, 68, 68, 0.08);
    border-left: 3px solid #ef4444;
    border-radius: 0 8px 8px 0;
    padding: 0.75rem 1rem;
    margin: 0.5rem 0;
}
</style>
""", unsafe_allow_html=True)

if "token" not in st.session_state:
    st.session_state.token = None
if "role" not in st.session_state:
    st.session_state.role = None
if "username" not in st.session_state:
    st.session_state.username = None
if "chat_history" not in st.session_state:
    st.session_state.chat_history = []


def logout():
    st.session_state.token = None
    st.session_state.role = None
    st.session_state.username = None
    st.session_state.chat_history = []


GUARDRAIL_BADGES = {
    "passed": ("badge-passed", "✓ Grounded in sources"),
    "flagged": ("badge-flagged", "⚠ May contain unsupported claims"),
    "unverified": ("badge-source", "Not verified"),
}


def render_response(entry):
    """Draws one assistant reply. Used for new replies and for the chat history."""
    outcome = entry["outcome"]
    if outcome != "answered":
        title = "Request blocked" if outcome == "blocked_injection" else "No accessible answer"
        st.markdown(
            f'<div class="blocked-box">🚫 <b>{title}</b><br>{entry["answer"]}</div>',
            unsafe_allow_html=True,
        )
        return

    st.markdown(entry["answer"].replace("<", "&lt;"))
    redacted = entry["redacted_count"]
    badges = [("badge-source", f"📄 {source}") for source in entry["sources"]]
    badges.append(
        ("badge-redacted", f"🔒 {redacted} PII masked") if redacted else ("badge-clean", "✓ No PII found")
    )
    badges.append(GUARDRAIL_BADGES.get(entry["guardrail_status"], GUARDRAIL_BADGES["unverified"]))
    spans = "".join(f'<span class="badge {style}">{label}</span>' for style, label in badges)
    st.markdown(f'<div class="meta-row">{spans}</div>', unsafe_allow_html=True)


def show_security_alerts():
    """Admin sidebar panel: users with repeated denied or blocked requests."""
    st.caption("**Security alerts**")
    try:
        response = requests.get(
            f"{API_URL}/admin/security-alerts",
            headers={"Authorization": f"Bearer {st.session_state.token}"},
            timeout=10,
        )
        response.raise_for_status()
        data = response.json()
    except requests.exceptions.RequestException:
        st.caption("Could not load alerts.")
        return
    for user in data["flagged_users"]:
        st.warning(f"{user['username']}: {user['blocked_count']} blocked in {data['window_minutes']} min")
    if not data["flagged_users"]:
        st.caption(f"No flagged users in the last {data['window_minutes']} min")
    st.button("Refresh", use_container_width=True)


def show_login():
    st.markdown(
        """
        <div class="main-header">
            <h1>🛡️ GuardRail RAG</h1>
            <p>Secure retrieval-augmented generation with RBAC, PII redaction & output validation</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    _, col, _ = st.columns([1, 2, 1])
    with col:
        with st.form("login_form"):
            username = st.text_input("Username")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Log in", use_container_width=True)

        if submitted:
            try:
                response = requests.post(
                    f"{API_URL}/login",
                    json={"username": username, "password": password},
                    timeout=10,
                )
                if response.status_code == 200:
                    data = response.json()
                    st.session_state.token = data["access_token"]
                    st.session_state.role = data["role"]
                    st.session_state.username = username
                    st.rerun()
                elif response.status_code == 429:
                    st.error(response.json()["detail"])
                else:
                    st.error("Invalid username or password.")
            except requests.exceptions.ConnectionError:
                st.error("Cannot reach the backend. Is `uvicorn main:app` running?")

        st.caption("Demo accounts (password: `password123`): **carol** (intern) · **bob** (employee) · **dave** (manager) · **admin**")


def show_chat():
    with st.sidebar:
        st.markdown("### 🛡️ GuardRail RAG")
        st.markdown("---")
        st.markdown(f"**{st.session_state.username}**")
        st.markdown(f'<span class="badge badge-role">{st.session_state.role}</span>', unsafe_allow_html=True)
        st.markdown("---")
        st.caption("**Security pipeline**")
        st.caption("① RBAC filtering")
        st.caption("② PII redaction")
        st.caption("③ Output validation")
        st.markdown("---")
        if st.session_state.role == "admin":
            show_security_alerts()
            st.markdown("---")
        if st.button("Log out", use_container_width=True):
            logout()
            st.rerun()

    st.markdown(
        """
        <div class="main-header">
            <h1>🛡️ GuardRail RAG</h1>
        </div>
        """,
        unsafe_allow_html=True,
    )

    for entry in st.session_state.chat_history:
        with st.chat_message("user"):
            st.write(entry["question"])
        with st.chat_message("assistant"):
            render_response(entry)

    question = st.chat_input("Ask a question...", max_chars=1000)
    if not question:
        return

    with st.chat_message("user"):
        st.write(question)
    with st.chat_message("assistant"):
        try:
            with st.spinner("Thinking..."):
                response = requests.post(
                    f"{API_URL}/query",
                    json={"question": question},
                    headers={"Authorization": f"Bearer {st.session_state.token}"},
                    timeout=260,  # answer + groundedness check, up to 120s each
                )
        except requests.exceptions.ConnectionError:
            st.error("Cannot reach the backend. Is `uvicorn main:app` running?")
            return
        except requests.exceptions.Timeout:
            st.error("The model took too long to answer. Please try again.")
            return

        if response.status_code == 200:
            entry = {**response.json(), "question": question}
            render_response(entry)
            st.session_state.chat_history.append(entry)
        elif response.status_code == 401:
            st.error("Session expired. Please log out and log in again.")
        else:
            st.error(response.json().get("detail", f"Error {response.status_code}"))


if st.session_state.token:
    show_chat()
else:
    show_login()
