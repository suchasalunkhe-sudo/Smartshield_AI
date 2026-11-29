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
      :root { --ink:#eaf1ff; --muted:#9aabc7; --panel:#111d32; --line:rgba(151,177,218,.15); }
      .stApp { background: radial-gradient(circle at 12% 0%, #14294a 0, #0a1324 38%, #080f1c 100%); color:var(--ink); }
      html, body, [class*="css"] { font-family:'DM Sans',sans-serif; }
      h1,h2,h3 { font-family:'Space Grotesk',sans-serif !important; color:#f4f7ff !important; }
      [data-testid="stSidebar"] { background:#0c1729; border-right:1px solid var(--line); }
      [data-testid="stSidebar"] * { color:#dce7fb; }
      .hero { padding:1.55rem 1.7rem; border:1px solid rgba(113,157,230,.24); border-radius:22px;
              background:linear-gradient(120deg,rgba(30,67,119,.72),rgba(17,29,50,.92)); margin-bottom:1.2rem; }
      .eyebrow { color:#7dd3fc; letter-spacing:.16em; font-size:.72rem; font-weight:700; text-transform:uppercase; }
      .hero-title { font-family:'Space Grotesk',sans-serif; font-size:2.45rem; font-weight:700; line-height:1.12; margin:.45rem 0; color:#f5f8ff; }
      .hero-copy { color:#b8c8e2; font-size:1rem; max-width:760px; }
      .panel { background:rgba(17,29,50,.88); border:1px solid var(--line); border-radius:18px; padding:1.15rem 1.25rem; }
      .metric-label { color:#9aabc7; font-size:.82rem; margin-bottom:.25rem; }
      .metric-value { color:#f4f7ff; font-family:'Space Grotesk',sans-serif; font-size:1.7rem; font-weight:700; }
      .small-muted { color:#9aabc7; font-size:.86rem; }
      .pill { display:inline-block; padding:.32rem .72rem; border-radius:99px; font-weight:700; font-size:.78rem; }
      .safe { color:#86efac; background:rgba(34,197,94,.13); border:1px solid rgba(34,197,94,.3); }
      .suspicious { color:#fcd34d; background:rgba(245,158,11,.13); border:1px solid rgba(245,158,11,.3); }
      .fraud { color:#fda4af; background:rgba(244,63,94,.13); border:1px solid rgba(244,63,94,.3); }
      div.stButton > button[kind="primary"] { background:linear-gradient(90deg,#2563eb,#0ea5e9); border:0; border-radius:11px; color:white; font-weight:700; min-height:2.8rem; }
      div.stButton > button[kind="primary"]:hover { border:0; filter:brightness(1.1); }
      .stTextArea textarea, .stTextInput input { background:#0b1628 !important; color:#edf4ff !important; border:1px solid #2b4163 !important; border-radius:10px !important; }
      div[data-baseweb="tab-list"] { gap:8px; }
      button[data-baseweb="tab"] { color:#b8c8e2 !important; }
      .warning-item { padding:.75rem .9rem; border:1px solid var(--line); border-radius:12px; margin:.45rem 0; background:rgba(7,16,30,.45); }
      .footer { color:#7285a5; font-size:.76rem; text-align:center; padding:1.5rem 0 .5rem; }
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
    """Return a demo assessment. This is NOT a real fraud detector."""
    text = f"{message} {url}".lower()
    suspicious_terms = [
        "urgent", "verify account", "password", "otp", "one-time",
        "bank details", "blocked", "prize", "winner", "claim now",
        "gift card", "payment failed", "click here", "limited time",
        "account suspended", "crypto", "investment guaranteed",
    ]
    matches = [term for term in suspicious_terms if term in text]
    has_url = bool(url.strip())
    url_shortener = any(x in url.lower() for x in ["bit.ly", "tinyurl.com", "t.co", "shorturl"])
    asks_for_credentials = any(x in text for x in ["password", "otp", "bank details", "verify account"])

    score = min(96, 12 + len(matches) * 13 + (18 if url_shortener else 0) + (12 if asks_for_credentials else 0))
    if score >= 65:
        category = "Potentially Fraudulent"
        status_class = "fraud"
        summary = "Several high-risk patterns were found. Treat this message or link with caution."
    elif score >= 30:
        category = "Suspicious"
        status_class = "suspicious"
        summary = "Some patterns deserve a closer look before you respond or open the link."
    else:
        category = "Safe"
        status_class = "safe"
        summary = "No obvious risk patterns were detected in this sample analysis."

    warnings = []
    if asks_for_credentials:
        warnings.append("Requests sensitive information such as a password, OTP, or bank details.")
    if url_shortener:
        warnings.append("Uses a shortened URL, which hides the destination address.")
    if matches:
        warnings.append("Contains urgency, reward, account, or payment-related wording.")
    if has_url and not url_shortener:
        warnings.append("A URL was supplied. Its destination has not been opened or verified.")
    if not warnings:
        warnings.append("No common warning phrases were detected by the demo rules.")

    recommendations = [
        "Do not share passwords, OTPs, PINs, or banking information.",
        "Verify requests through the organisation's official app or website.",
        "Avoid opening unexpected links or downloading unknown attachments.",
    ]
    if score >= 65:
        recommendations.insert(0, "Do not click the link or send money until independently verified.")

    # 10. Return analysis result
    return {
        "category": category,
        "status_class": status_class,
        "score": risk_score,
        "summary": summary,
        "warnings": warnings,
        "recommendations": recommendations,
        "matched_signals": matches,
        "message": message.strip(),
        "url": supplied_url,
        "time": datetime.now().strftime("%d %b %Y, %I:%M %p"),
        "risk_score": risk_score,
        "reasons": reasons,
        "recommendation": recommendation,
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
