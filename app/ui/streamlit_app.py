"""Streamlit workspace for MASKGUARD. Authorization and SQL remain in FastAPI."""

from __future__ import annotations

import json
import os
from typing import Any

import streamlit as st
from dotenv import load_dotenv

from app.ui.client import APIError, MaskguardAPIClient, available_pages, role_description, role_label, treatment_groups


load_dotenv()

st.set_page_config(page_title="MASKGUARD | Secure data workspace", page_icon="🛡️", layout="wide")

_ROLE_CONTEXT = {
    "ADMIN": ("Security administration", "Review approved data access, masking outcomes, and platform readiness."),
    "ANALYST": ("Analytics workspace", "Explore approved business data while sensitive outputs remain protected."),
    "SUPPORT_AGENT": ("Customer support workspace", "Use approved customer support fields with backend-applied masking."),
    "AUDITOR": ("Audit workspace", "Review approved data with PII masking and financial redaction applied."),
}

st.markdown(
    """
    <style>
      :root { color-scheme: light; }
      .stApp { background: #f3f6fa; color: #14263d; }
      [data-testid="stAppViewContainer"] { background: #f3f6fa; }
      [data-testid="stHeader"] { background: rgba(243,246,250,.92); }
      .block-container { max-width: 1440px; padding: 1.5rem 2.2rem 3rem; }
      [data-testid="stSidebar"] { background: #0b1728; border-right: 1px solid #1a2b42; }
      [data-testid="stSidebar"] * { color: #dce7f2; }
      [data-testid="stSidebar"] [data-testid="stRadio"] label { border-radius: 8px; padding: .25rem .45rem; }
      [data-testid="stSidebar"] [data-testid="stRadio"] label:hover { background: #152840; }
      h1, h2, h3 { color: #132b45; letter-spacing: -.025em; }
      h1 { font-size: clamp(1.65rem, 3vw, 2.3rem) !important; }
      h2 { font-size: 1.45rem !important; }
      p, label, .stMarkdown { color: #42566c; }
      [data-testid="stMetric"] { background: #fff; border: 1px solid #dce5ee; border-radius: 12px;
        padding: 1rem 1.1rem; box-shadow: 0 2px 8px rgba(13,36,59,.035); }
      [data-testid="stMetricLabel"] { color: #60758a; }
      [data-testid="stMetricValue"] { color: #132b45; }
      [data-testid="stDataFrame"] { border: 1px solid #dce5ee; border-radius: 10px; overflow: hidden; }
      .st-key-maskguard_sql_editor textarea,
      .st-key-maskguard_parameters_editor textarea {
        color: #F9FAFB !important;
        background-color: #111827 !important;
        caret-color: #F9FAFB !important;
        -webkit-text-fill-color: #F9FAFB !important;
        border-color: #334155 !important;
        color-scheme: dark;
      }
      .st-key-maskguard_sql_editor textarea::placeholder,
      .st-key-maskguard_parameters_editor textarea::placeholder {
        color: #9CA3AF !important;
        -webkit-text-fill-color: #9CA3AF !important;
        opacity: 1;
      }
      .st-key-maskguard_sql_editor [data-baseweb="textarea"]:focus-within,
      .st-key-maskguard_parameters_editor [data-baseweb="textarea"]:focus-within {
        border-color: #22D3EE !important;
        box-shadow: 0 0 0 1px #22D3EE !important;
      }
      .st-key-maskguard_sql_editor textarea::selection,
      .st-key-maskguard_parameters_editor textarea::selection {
        color: #FFFFFF !important;
        -webkit-text-fill-color: #FFFFFF !important;
        background: #155E75 !important;
      }
      .mg-brand { display:flex; align-items:center; gap:.72rem; margin: .2rem 0 2rem; }
      .mg-mark { width:2.4rem; height:2.4rem; display:grid; place-items:center; border-radius:9px;
        color:#061727; background:#50d3dc; font-size:1.25rem; font-weight:800; }
      .mg-brand-name { color:#f3f8fc; font-size:1.05rem; font-weight:750; letter-spacing:.09em; }
      .mg-brand-caption { color:#8ea5bb; font-size:.72rem; margin-top:.12rem; }
      .mg-topbar { display:flex; justify-content:space-between; align-items:center; gap:1rem;
        border-bottom:1px solid #dce5ee; padding:.15rem 0 1rem; margin-bottom:1.6rem; }
      .mg-topbar-title { color:#142a43; font-size:1rem; font-weight:700; }
      .mg-topbar-meta { color:#60758a; font-size:.86rem; text-align:right; }
      .mg-role-pill { display:inline-block; border:1px solid #a8dfe2; border-radius:99px; padding:.24rem .65rem;
        color:#096b77; background:#eaf9fa; font-size:.75rem; font-weight:700; letter-spacing:.04em; }
      .mg-login-wrap { max-width: 520px; margin: clamp(1rem, 6vh, 4rem) auto; }
      .mg-login-brand { background:#0b1728; border-radius:16px 16px 0 0; padding:1.5rem 1.7rem; }
      .mg-login-brand h1 { color:#f3f8fc !important; margin:.7rem 0 .25rem; }
      .mg-login-brand p { color:#b4c6d7; margin:0; }
      .mg-login-panel { background:white; border:1px solid #dce5ee; border-top:0; border-radius:0 0 16px 16px;
        padding:1.5rem 1.7rem; box-shadow:0 12px 35px rgba(13,36,59,.08); }
      .mg-kicker { color:#078a96; text-transform:uppercase; font-size:.72rem; font-weight:750; letter-spacing:.12em; }
      .mg-section-note { color:#6b7f93; margin-top:-.45rem; margin-bottom:1.1rem; }
      div.stButton > button[kind="primary"], button[kind="primaryFormSubmit"] { background:#087d8a; border-color:#087d8a; }
      div.stButton > button[kind="primary"]:hover, button[kind="primaryFormSubmit"]:hover { background:#066773; border-color:#066773; }
      @media (max-width: 700px) {
        .block-container { padding:1rem .8rem 2rem; }
        .mg-topbar { align-items:flex-start; flex-direction:column; }
        .mg-topbar-meta { text-align:left; }
        .mg-login-wrap { margin:1rem auto; }
        .mg-login-brand, .mg-login-panel { padding:1.2rem; }
      }
    </style>
    """,
    unsafe_allow_html=True,
)


def _clear_session() -> None:
    for key in (
        "maskguard_access_token", "maskguard_identity", "maskguard_api_origin",
        "maskguard_last_query_response", "maskguard_last_query_id", "maskguard_audit_records",
        "maskguard_sql", "maskguard_parameters", "maskguard_pending_origin",
    ):
        st.session_state.pop(key, None)


def _client_for_session() -> MaskguardAPIClient:
    origin = st.session_state.get("maskguard_api_origin")
    return MaskguardAPIClient(origin)


def _show_header(identity: dict[str, str], selected_page: str) -> None:
    role = role_label(identity["role"])
    st.markdown(
        f'<div class="mg-topbar"><div class="mg-topbar-title">{selected_page}</div>'
        f'<div class="mg-topbar-meta">{identity["username"]} &nbsp; <span class="mg-role-pill">{role}</span></div></div>',
        unsafe_allow_html=True,
    )
    if st.button("Log out", type="secondary", key="maskguard_logout"):
        _clear_session()
        st.rerun()


def _login_page() -> None:
    st.markdown('<div class="mg-login-wrap"><div class="mg-login-brand">'
                '<div class="mg-mark">M</div><h1>MASKGUARD</h1>'
                '<p>Secure access to approved BFSI data</p></div><div class="mg-login-panel">'
                '<div class="mg-kicker">Identity verification</div><h2>Sign in to your workspace</h2>',
                unsafe_allow_html=True)
    st.caption("Your access role is verified by MASKGUARD. It cannot be selected here.")
    origin_default = os.environ.get("MASKGUARD_API_URL", "http://127.0.0.1:8000")
    origin = st.text_input("FastAPI origin", value=st.session_state.get("maskguard_pending_origin", origin_default),
                          help="Use localhost for local demos, or HTTPS for a remote API.", key="maskguard_api_origin_input")
    with st.form("maskguard_login", clear_on_submit=True):
        username = st.text_input("Username", key="maskguard_username_input")
        password = st.text_input("Password", type="password", key="maskguard_password_input")
        submitted = st.form_submit_button("Sign in securely", type="primary", use_container_width=True, key="maskguard_login_submit")
    st.markdown('</div></div>', unsafe_allow_html=True)
    if not submitted:
        return
    st.session_state["maskguard_pending_origin"] = origin
    if not username or not password:
        st.error("Enter your username and password.")
        return
    try:
        with st.spinner("Authenticating with MASKGUARD…"):
            client = MaskguardAPIClient(origin)
            token, identity = client.authenticate(username.strip(), password)
    except ValueError as error:
        st.error(str(error))
        return
    except APIError as error:
        st.error(error.safe_message)
        return
    # Keep the access token only in server-side Streamlit session state.
    st.session_state["maskguard_access_token"] = token
    st.session_state["maskguard_identity"] = identity
    st.session_state["maskguard_api_origin"] = client.base_url
    st.session_state.pop("maskguard_pending_origin", None)
    st.rerun()


def _page_intro(title: str, description: str) -> None:
    st.markdown(f'<div class="mg-kicker">MASKGUARD WORKSPACE</div><h1>{title}</h1>', unsafe_allow_html=True)
    st.markdown(f'<div class="mg-section-note">{description}</div>', unsafe_allow_html=True)


def _render_treatments(actions: dict[str, str]) -> None:
    unmasked, protected = treatment_groups(actions)
    if unmasked:
        st.success("Permitted unmasked by backend policy: " + ", ".join(f"`{name}`" for name in unmasked))
    if protected:
        details = ", ".join(f"`{name}` ({action})" for name, action in protected)
        st.info("Protected by backend masking policy: " + details)
    st.caption("Treatments are reported by the gateway after authorization; the interface does not decide access or masking.")


def _query_page(client: MaskguardAPIClient, token: str, identity: dict[str, str]) -> None:
    _page_intro("SQL query workspace", "Submit a read-only query through the authenticated gateway and review its returned treatments.")
    st.info(role_description(identity["role"]))
    st.caption("Results are authorized and masked by the FastAPI gateway before they reach this page.")
    with st.form("maskguard_query"):
        purpose = st.selectbox(
            "Declared business purpose",
            ("general_read", "customer_support", "risk_analytics", "audit_review"),
            help="Purpose only narrows the authenticated role's existing access; it never grants new permissions.",
        )
        sql = st.text_area("SQL SELECT", value=st.session_state.get("maskguard_sql", "SELECT emailid, mob_no FROM customers LIMIT 5"),
                           height=150, help="Only queries accepted by your backend role policy will run.", key="maskguard_sql_editor")
        parameters_text = st.text_area("Named parameters (JSON object)", value=st.session_state.get("maskguard_parameters", "{}"), height=90,
                                       help='For example: {"customer_id": "CUST-123"} for SQL using :customer_id.', key="maskguard_parameters_editor")
        submitted = st.form_submit_button("Run query", type="primary", key="maskguard_run_query")
    if submitted:
        st.session_state["maskguard_sql"] = sql
        st.session_state["maskguard_parameters"] = parameters_text
        try:
            parameters: Any = json.loads(parameters_text or "{}")
            if not isinstance(parameters, dict):
                raise ValueError("Parameters must be a JSON object.")
            with st.spinner("Submitting query to the MASKGUARD API…"):
                response = client.query(token, sql, parameters, purpose=purpose)
        except json.JSONDecodeError:
            st.error("Parameters must be valid JSON.")
            return
        except ValueError as error:
            st.error(str(error))
            return
        except APIError as error:
            if error.status_code == 401:
                _clear_session()
                st.error(error.safe_message)
                return
            st.error(error.safe_message)
            return
        st.session_state["maskguard_last_query_response"] = response
        st.session_state["maskguard_last_query_id"] = response.get("query_id", "")

    response = st.session_state.get("maskguard_last_query_response")
    if not isinstance(response, dict):
        return
    st.divider()
    st.subheader("Gateway result")
    st.success(f"Query completed · {response.get('returned_rows', len(response['rows']))} row(s)")
    if response.get("query_id"):
        st.caption(f"Query ID: `{response['query_id']}`")
    _render_treatments(response.get("masking_actions_by_column", {}))
    if response.get("decision_reason"):
        st.caption(f"Context policy: {response.get('policy_rule_id', 'baseline')} · {response['decision_reason']}")
    if response["rows"]:
        st.dataframe(response["rows"], width="stretch", hide_index=True)
    else:
        st.info("The query returned no rows.")


def _audit_page(client: MaskguardAPIClient, token: str) -> None:
    _page_intro("Audit log", "Review persistent query outcomes and masking metadata recorded by the backend.")
    st.caption("Audit records contain query metadata and masking counts, not SQL text, parameter values, or result rows.")
    if st.button("Load or refresh audit records", type="primary", key="maskguard_refresh_audit"):
        try:
            with st.spinner("Loading audit records…"):
                st.session_state["maskguard_audit_records"] = client.audit(token)
        except APIError as error:
            if error.status_code == 401:
                _clear_session()
                st.error(error.safe_message)
                return
            st.error(error.safe_message)
            return
    records = st.session_state.get("maskguard_audit_records")
    if records is None:
        st.info("Load the latest audit records from the backend.")
        return
    if not records:
        st.info("No audit records are available yet.")
        return
    st.dataframe(records, width="stretch", hide_index=True)


def _load_schema(client: MaskguardAPIClient, token: str) -> dict[str, list[dict[str, str]]] | None:
    try:
        return client.schema(token)
    except APIError as error:
        if error.status_code == 401:
            _clear_session()
        st.error(error.safe_message)
        return None


def _dashboard_page(client: MaskguardAPIClient, token: str, identity: dict[str, str]) -> None:
    role = identity["role"]
    title, description = _ROLE_CONTEXT.get(role, ("Secure data workspace", role_description(role)))
    _page_intro(title, description)
    st.info(role_description(role))
    schema = _load_schema(client, token)
    if schema is None:
        return
    try:
        status = client.status(token)
    except APIError as error:
        if error.status_code == 401:
            _clear_session()
        st.warning("Live backend status is unavailable. See the verification reports for tested scope and limitations.")
        status = None
    columns = [column for table_columns in schema.values() for column in table_columns]
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Database tables", len(schema))
    col2.metric("Reviewed columns", sum(column["classification"] != "UNKNOWN_RESTRICTED" for column in columns))
    col3.metric("Restricted for this role", sum(column["access"] == "D" for column in columns))
    if status:
        col4.metric("Banking data backend", status.get("banking_backend", "unknown").upper())
        st.markdown("### Verification context")
        st.caption(status.get("backend_verification", "Verification status unavailable."))
        st.caption(status.get("integrity_evidence", "Integrity evidence unavailable."))
        st.caption("Live metadata above describes the connected API. Integrity and backend verification notes describe recorded test evidence.")
        st.markdown("#### Visible classification summary")
        st.dataframe([
            {"Classification": label, "Visible columns": count}
            for label, count in sorted(status.get("classification_summary", {}).items())
        ], width="stretch", hide_index=True)
    st.markdown("### Workspace overview")
    left, right = st.columns([1.5, 1])
    with left:
        st.markdown("<div class='mg-card'><strong>Data access</strong><br/>Schema metadata reflects the role authenticated by MASKGUARD. Query authorization remains enforced by the API.</div>", unsafe_allow_html=True)
    with right:
        st.markdown(f"<div class='mg-card'><strong>Active workspace</strong><br/><span class='mg-role-pill'>{role_label(role)}</span><br/><br/>{title}</div>", unsafe_allow_html=True)


def _database_overview_page(client: MaskguardAPIClient, token: str) -> None:
    _page_intro("Database overview", "Explore authorized schema metadata without exposing source records or sample values.")
    schema = _load_schema(client, token)
    if schema is None:
        return
    rows = [
        {"Table": table, "Column": column["column"], "Classification": column["classification"], "Role access": column["access"]}
        for table, columns in schema.items() for column in columns
    ]
    st.dataframe(rows, width="stretch", hide_index=True)


def _classification_page(client: MaskguardAPIClient, token: str) -> None:
    _page_intro("Data classification", "Review classification tags supplied by the backend for schema columns visible to your role.")
    schema = _load_schema(client, token)
    if schema is None:
        return
    groups: dict[str, list[str]] = {}
    for table, columns in schema.items():
        for column in columns:
            for tag in column["classification"].split(","):
                groups.setdefault(tag, []).append(f"{table}.{column['column']}")
    for tag, members in sorted(groups.items()):
        with st.expander(f"{tag} · {len(members)} column(s)"):
            st.write(", ".join(f"`{member}`" for member in sorted(members)))


def _scanner_page(client: MaskguardAPIClient, token: str) -> None:
    _page_intro("Scanner results", "Review sensitive-data scan status and classification findings reported by the API.")
    st.caption("The scanner stores classifications and counts only. Sample values are not returned to this page.")
    try:
        report = client.scanner(token)
    except APIError as error:
        if error.status_code == 401:
            _clear_session()
        st.error(error.safe_message)
        return
    if not report.get("available"):
        st.warning("Scanner findings are unavailable for this injected backend.")
        return
    a, b, c = st.columns(3)
    a.metric("Tables inspected", report.get("table_count", 0))
    b.metric("Columns inspected", report.get("column_count", 0))
    c.metric("Sample limit per table", report.get("sample_limit_per_table", 0))
    st.subheader("Tables")
    st.dataframe(report.get("tables", []), width="stretch", hide_index=True)
    findings = report.get("findings", [])
    st.subheader("Findings")
    st.dataframe([
        {"Table": f["table"], "Column": f["column"], "Type": f["data_type"],
         "Tags": ", ".join(f["tags"]), "Confidence": f["confidence"],
         "Status": f["status"], "Samples": f["samples_inspected"],
         "Reason": "; ".join(f["reasons"])}
        for f in findings
    ], width="stretch", hide_index=True)


def _system_health_page(client: MaskguardAPIClient, token: str) -> None:
    _page_intro("System health", "Review readiness checks returned by the authenticated API.")
    try:
        checks = client.readiness(token)
    except APIError as error:
        if error.status_code == 401:
            _clear_session()
        st.error(error.safe_message)
        return
    st.dataframe(checks, width="stretch", hide_index=True)


def _render_sidebar(identity: dict[str, str]) -> str:
    st.sidebar.markdown(
        '<div class="mg-brand"><div class="mg-mark">M</div><div><div class="mg-brand-name">MASKGUARD</div>'
        '<div class="mg-brand-caption">BFSI DATA SECURITY</div></div></div>',
        unsafe_allow_html=True,
    )
    st.sidebar.markdown('<div class="mg-kicker">Workspace</div>', unsafe_allow_html=True)
    pages = list(available_pages(identity["role"]))
    selected = st.sidebar.radio("Navigation", pages, label_visibility="collapsed", key="maskguard_workspace")
    st.sidebar.divider()
    st.sidebar.caption(f"Signed in as **{identity['username']}**")
    st.sidebar.markdown(f'<span class="mg-role-pill">{role_label(identity["role"])}</span>', unsafe_allow_html=True)
    return selected


def main() -> None:
    token = st.session_state.get("maskguard_access_token")
    if not token:
        _login_page()
        return
    try:
        client = _client_for_session()
        with st.spinner("Verifying your session…"):
            identity = client.current_user(token)
    except (APIError, ValueError) as error:
        _clear_session()
        message = error.safe_message if isinstance(error, APIError) else "The configured API origin is invalid. Sign in again."
        st.error(message)
        return
    st.session_state["maskguard_identity"] = identity
    selected = _render_sidebar(identity)
    _show_header(identity, selected)
    if selected == "Dashboard":
        _dashboard_page(client, token, identity)
    elif selected == "Database Overview":
        _database_overview_page(client, token)
    elif selected == "Classification":
        _classification_page(client, token)
    elif selected == "Scanner Results":
        _scanner_page(client, token)
    elif selected == "System Health":
        _system_health_page(client, token)
    elif selected == "Audit Log":
        # Navigation is presentation only; FastAPI independently enforces ADMIN authorization.
        _audit_page(client, token)
    else:
        _query_page(client, token, identity)


if __name__ == "__main__":
    main()
