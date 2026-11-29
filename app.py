from datetime import datetime
from urllib.parse import urlsplit

import streamlit as st

from detector import analyze_message
from database import init_db, save_analysis, get_history


# ------------------------------------------------------------
# SmartShield AI - Frontend prototype
# This file uses mock results only. Replace analyze_input()
# with the AI/ML backend integration when it is ready.
# ------------------------------------------------------------

st.set_page_config(
    page_title="SmartShield AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Space+Grotesk:wght@500;600;700&display=swap');

    :root {
        --ink: #eaf1ff;
        --muted: #9aabc7;
        --panel: #111d32;
        --line: rgba(151,177,218,.15);
    }

    .stApp {
        background: radial-gradient(circle at 12% 0%, #14294a 0, #0a1324 38%, #080f1c 100%);
        color: var(--ink);
    }

    html, body, [class*="css"] {
        font-family: 'DM Sans', sans-serif;
    }

    h1, h2, h3 {
        font-family: 'Space Grotesk', sans-serif !important;
        color: #f4f7ff !important;
    }

    [data-testid="stSidebar"] {
        background: #0c1729;
        border-right: 1px solid var(--line);
    }

    [data-testid="stSidebar"] * {
        color: #dce7fb;
    }

    .hero {
        padding: 1.55rem 1.7rem;
        border: 1px solid rgba(113,157,230,.24);
        border-radius: 22px;
        background: linear-gradient(120deg, rgba(30,67,119,.72), rgba(17,29,50,.92));
        margin-bottom: 1.2rem;
    }

    .eyebrow {
        color: #7dd3fc;
        letter-spacing: .16em;
        font-size: .72rem;
        font-weight: 700;
        text-transform: uppercase;
    }

    .hero-title {
        font-family: 'Space Grotesk', sans-serif;
        font-size: 2.45rem;
        font-weight: 700;
        line-height: 1.12;
        margin: .45rem 0;
        color: #f5f8ff;
    }

    .hero-copy {
        color: #b8c8e2;
        font-size: 1rem;
        max-width: 760px;
    }

    .panel {
        background: rgba(17,29,50,.88);
        border: 1px solid var(--line);
        border-radius: 18px;
        padding: 1.15rem 1.25rem;
        box-shadow: 0 8px 25px rgba(0,0,0,.18);
        transition: border-color .2s ease, transform .2s ease;
    }

    .panel:hover {
        border-color: rgba(56,189,248,.45);
        transform: translateY(-2px);
    }

    .metric-label {
        color: #9aabc7;
        font-size: .82rem;
        margin-bottom: .25rem;
    }

    .metric-value {
        color: #f4f7ff;
        font-family: 'Space Grotesk', sans-serif;
        font-size: 1.7rem;
        font-weight: 700;
    }

    .small-muted {
        color: #9aabc7;
        font-size: .86rem;
    }

    .pill {
        display: inline-block;
        padding: .32rem .72rem;
        border-radius: 99px;
        font-weight: 700;
        font-size: .78rem;
    }

    .safe {
        color: #86efac;
        background: rgba(34,197,94,.13);
        border: 1px solid rgba(34,197,94,.3);
    }

    .suspicious {
        color: #fcd34d;
        background: rgba(245,158,11,.13);
        border: 1px solid rgba(245,158,11,.3);
    }

    .fraud {
        color: #fda4af;
        background: rgba(244,63,94,.13);
        border: 1px solid rgba(244,63,94,.3);
    }

    /* Consistent, readable input fields */
    .stTextArea textarea,
    .stTextInput input,
    [data-baseweb="input"] input,
    [data-baseweb="textarea"] textarea {
    background-color: #1b2d47 !important;
    color: #eaf1ff !important;
    -webkit-text-fill-color: #eaf1ff !important;
    border: 1px solid #5275a5 !important;
    border-radius: 12px !important;
    font-size: 16px !important;
    font-weight: 500 !important;
    caret-color: #38bdf8 !important;
}

/* Visible placeholder text */
.stTextArea textarea::placeholder,
.stTextInput input::placeholder,
textarea::placeholder,
input::placeholder {
    color: #cbd5e1 !important;
    -webkit-text-fill-color: #cbd5e1 !important;
    opacity: 1 !important;
    font-weight: 500 !important;
}

/* Input labels */
.stTextArea label,
.stTextInput label {
    color: #eaf1ff !important;
    font-weight: 600 !important;
}

    /* Professional primary buttons */
    div.stButton > button[kind="primary"] {
        background: linear-gradient(90deg, #2563eb, #06b6d4) !important;
        border: none !important;
        border-radius: 12px !important;
        color: #ffffff !important;
        font-size: 16px !important;
        font-weight: 700 !important;
        min-height: 3rem !important;
        transition: all .2s ease;
    }

    div.stButton > button[kind="primary"]:hover {
        filter: brightness(1.15);
        transform: translateY(-2px);
    }

    div[data-baseweb="tab-list"] {
        gap: 8px;
    }

    button[data-baseweb="tab"] {
        color: #b8c8e2 !important;
    }

    /* Warning indicators */
    .warning-item {
        padding: .75rem .9rem;
        border: 1px solid var(--line);
        border-radius: 12px;
        margin: .45rem 0;
        background: rgba(7,16,30,.45);
        border-left: 3px solid #f59e0b;
        transition: background .2s ease;
    }

    .warning-item:hover {
        background: rgba(30,50,80,.75);
    }

    .footer {
        color: #7285a5;
        font-size: .76rem;
        text-align: center;
        padding: 1.5rem 0 .5rem;
    }
</style>
    """,
    unsafe_allow_html=True,
)


def initialize_state():
    init_db()

    if "history" not in st.session_state:
        saved_records = get_history()

        st.session_state.history = [
            {
                "category": row["category"],
                "score": row["risk_score"],
                "summary": row["recommendation"],
                "warnings": row["reasons"].split("; "),
                "recommendations": [row["recommendation"]],
                "matched_signals": [],
                "message": row["input_text"],
                "url": "",
                "time": row["created_at"],
            }
            for row in saved_records
        ]

    if "latest_result" not in st.session_state:
        st.session_state.latest_result = None


def analyze_input(message: str, url: str) -> dict:
    """Connect the frontend to the actual SmartShield AI detector."""

    message = message.strip()
    url = url.strip()

    results = []

    # Analyse message using the trained ML model and context checks
    if message:
        results.append(
            analyze_message(message, input_type="message")
        )

    # Analyse URL using URL security rules
    if url:
        results.append(
            analyze_message(url, input_type="url")
        )

    # Use the highest detected risk score
    risk_score = max(item["risk_score"] for item in results)

    # Combine warning indicators
    reasons = []
    for item in results:
        reasons.extend(item["reasons"])

    reasons = list(dict.fromkeys(reasons))

    # Classification
    if risk_score >= 60:
        category = "Potentially Fraudulent"
        status_class = "fraud"
        summary = "High-risk warning indicators detected. Do not trust this content without independent verification."

    elif risk_score >= 30:
        category = "Suspicious"
        status_class = "suspicious"
        summary = "Suspicious indicators detected. Verify the sender or website before taking action."

    else:
        category = "Safe"
        status_class = "safe"
        summary = "No major warning indicators were detected. This does not guarantee safety."

    if not reasons:
        reasons = ["No major suspicious indicators detected"]

    recommendations = [
        "Never share passwords, OTPs, PINs or banking information.",
        "Verify websites through their official addresses.",
        "Do not open unexpected links or download unknown attachments."
    ]

    if risk_score >= 60:
        recommendations.insert(
            0,
            "Avoid clicking the link or sharing information."
        )

    recommendation = recommendations[0]

    return {
        "category": category,
        "status_class": status_class,
        "score": risk_score,
        "risk_score": risk_score,
        "summary": summary,
        "warnings": reasons,
        "reasons": reasons,
        "recommendations": recommendations,
        "recommendation": recommendation,
        "matched_signals": reasons,
        "message": message,
        "url": url,
        "time": datetime.now().strftime("%d %b %Y, %I:%M %p")
    }
initialize_state()

with st.sidebar:
    st.markdown("## 🛡️ SmartShield AI")

    st.info(
    "Safety notice: SmartShield AI provides an automated risk "
    "assessment, not a guarantee that a message or URL is safe. "
    "Never share OTPs, passwords, PINs or banking details. "
    "Verify suspicious requests through official channels."
 )
    st.caption("Digital threat awareness dashboard")
    st.caption(
    "Privacy notice: Analysis runs locally in this prototype. "
    "Submitted messages and URLs are stored in local analysis history "
    "on this device. Do not enter real passwords, OTPs or banking details."
)
    st.markdown("---")
    page = st.radio("NAVIGATION", ["Home & Analyze", "Dashboard", "Analysis History"], label_visibility="visible")
    st.markdown("---")
    st.markdown("**Prototype status**")
    st.success("Frontend demo is active")
    st.caption("AI/ML backend connected. Prototype risk assessment is active.")
    st.markdown("---")
    st.caption("SmartShield AI · Stay alert. Stay protected.")

if page == "Home & Analyze":
    st.markdown(
        """
        <div class="hero">
          <div class="eyebrow">AI-powered digital safety assistant</div>
          <div class="hero-title">Think before you click.<br>Stay one step ahead.</div>
          <div class="hero-copy">Review suspicious messages and links with a clear risk overview, warning indicators,
          and practical safety recommendations.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    left, right = st.columns([1.25, .75], gap="large")
    with left:
        st.markdown("### 🔎 Analyze a message or link")
        message = st.text_area(
            "Message content",
            placeholder="Paste an SMS, email, social media message, or any text you want to review...",
            height=165,
        )
        url = st.text_input("Website URL (optional)", placeholder="https://example.com")
        st.caption("Demo note: do not enter real passwords, OTPs, banking details, or other private information.")
        analyze_clicked = st.button("🛡️  Analyze now", type="primary", use_container_width=True)

        if analyze_clicked:
            if not message.strip() and not url.strip():
                st.warning("Enter a message or a URL to begin the demo analysis.")
            else:
               result = analyze_input(message, url)
               st.session_state.latest_result = result
               input_text = f"{message}\n{url}".strip()
               save_analysis(result, input_text)
               st.session_state.history.insert(0, result)
               st.success("SmartShield AI analysis completed!")
    with right:
        st.markdown("### What SmartShield checks")
        st.markdown(
            """
            <div class="panel">
              <p>🔐 <b>Credential requests</b><br><span class="small-muted">Password, OTP and banking-detail prompts</span></p>
              <p>⏱️ <b>Urgency signals</b><br><span class="small-muted">Pressure tactics and account-threat wording</span></p>
              <p>🔗 <b>Link indicators</b><br><span class="small-muted">Shortened URLs and unverified destinations</span></p>
              <p>🎁 <b>Reward and payment claims</b><br><span class="small-muted">Unexpected prizes, payments and offers</span></p>
            </div>
            """,
            unsafe_allow_html=True,
        )

    result = st.session_state.latest_result
    if result:
        st.markdown("---")
        st.markdown("### 📊 Analysis result")
        a, b = st.columns([1, 2])
        with a:
            st.markdown(
                f'<div class="panel"><div class="metric-label">ASSESSMENT</div>'
                f'<div style="margin:.45rem 0"><span class="pill {result["status_class"]}">{result["category"]}</span></div>'
                f'<div class="metric-label" style="margin-top:1rem">RISK SCORE</div>'
                f'<div class="metric-value">{result["score"]}<span style="font-size:.9rem;color:#9aabc7"> / 100</span></div></div>',
                unsafe_allow_html=True,
            )
            st.progress(result["score"] / 100)
            st.caption("Higher score means more warning signals in this demo.")
        with b:
            st.markdown(f'<div class="panel"><b>Assessment summary</b><p class="small-muted">{result["summary"]}</p></div>', unsafe_allow_html=True)
            st.markdown("**Warning indicators**")
            for warning in result["warnings"]:
                st.markdown(f'<div class="warning-item">⚠️ {warning}</div>', unsafe_allow_html=True)

        st.markdown("**Safety recommendations**")
        for recommendation in result["recommendations"]:
            st.markdown(f"- {recommendation}")

        with st.expander("View analyzed input"):
            st.write("**Message:**", result["message"] or "—")
            st.write("**URL:**", result["url"] or "—")
            st.caption(f"Analyzed at {result['time']} · Demo rules only")

elif page == "Dashboard":
    st.markdown("## 📈 Security dashboard")
    st.caption("A snapshot of analyses performed in this browser session.")
    history = st.session_state.history
    total = len(history)
    safe_count = sum(x["category"] == "Safe" for x in history)
    suspicious_count = sum(x["category"] == "Suspicious" for x in history)
    fraud_count = sum(x["category"] == "Potentially Fraudulent" for x in history)
    avg_score = round(sum(x["score"] for x in history) / total) if total else 0

    c1, c2, c3, c4 = st.columns(4)
    metrics = [
        (c1, "Total analyses", total),
        (c2, "Safe", safe_count),
        (c3, "Suspicious", suspicious_count),
        (c4, "Potentially fraudulent", fraud_count),
    ]
    for col, label, value in metrics:
        with col:
            st.markdown(f'<div class="panel"><div class="metric-label">{label}</div><div class="metric-value">{value}</div></div>', unsafe_allow_html=True)

    st.markdown("")
    lcol, rcol = st.columns(2)
    with lcol:
        st.markdown("### Category breakdown")
        if total:
            st.bar_chart({"Analyses": {"Safe": safe_count, "Suspicious": suspicious_count, "Potentially Fraudulent": fraud_count}})
        else:
            st.info("Your category breakdown will appear after your first analysis.")
    with rcol:
        st.markdown("### Average risk score")
        if total:
            st.metric("Session average", f"{avg_score}/100")
            st.progress(avg_score / 100)
        else:
            st.info("No risk scores yet. Run a demo analysis to populate the dashboard.")

    st.markdown("### Recent activity")
    if history:
        for item in history[:5]:
            st.markdown(
                f'<div class="warning-item"><b>{item["category"]}</b> · Risk {item["score"]}/100'
                f'<br><span class="small-muted">{item["time"]}</span></div>',
                unsafe_allow_html=True,
            )
    else:
        st.caption("No activity recorded in this session.")

else:
    st.markdown("## 🕘 Analysis history")
    st.caption("Previous demo analyses from the current browser session.")
    history = st.session_state.history
    if not history:
        st.info("No analysis history yet. Visit Home & Analyze to run your first check.")
    else:
        if st.button("Clear session history"):
            st.session_state.history = []
            st.session_state.latest_result = None
            st.rerun()

        for index, item in enumerate(history, start=1):
            with st.expander(f"{index}. {item['category']} · Risk {item['score']}/100 · {item['time']}", expanded=(index == 1)):
                st.write(item["summary"])
                if item["message"]:
                    st.write("**Message:**", item["message"])
                if item["url"]:
                    st.write("**URL:**", item["url"])
                st.write("**Warnings:**")
                for warning in item["warnings"]:
                    st.write(f"- {warning}")

st.markdown(
    '<div class="footer">SmartShield AI · Frontend prototype · Demo results are illustrative and are not a security verdict.</div>',
    unsafe_allow_html=True,
)
