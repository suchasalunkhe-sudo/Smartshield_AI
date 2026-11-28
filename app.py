import re
from datetime import datetime
from urllib.parse import urlsplit

import streamlit as st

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
    if "history" not in st.session_state:
        st.session_state.history = []
    if "latest_result" not in st.session_state:
        st.session_state.latest_result = None


def analyze_input(message: str, url: str) -> dict:
    """Improved rule-based threat assessment. Not a real AI model."""

    text = f"{message} {url}".lower()
    score = 0
    warnings = []
    signals = []

    # 1. Credential requests
    credential_patterns = [
        r"\bpassword\b",
        r"\botp\b",
        r"\bone[- ]time password\b",
        r"\bpin\b",
        r"\bbank details\b",
        r"\bcard details\b",
        r"\bverify your account\b",
        r"\benter your credentials\b",
        r"\bshare your password\b",
    ]

    if any(re.search(p, text) for p in credential_patterns):
        score += 30
        signals.append("Credential-related request")
        warnings.append(
            "The message contains language associated with "
            "requests for sensitive account information."
        )

    # 2. Urgency signals
    urgency_patterns = [
        r"\bimmediately\b",
        r"\burgent\b",
        r"\bright now\b",
        r"\btoday\b",
        r"\bwithin \d+ hours?\b",
        r"\bact now\b",
        r"\blimited time\b",
        r"\bfinal warning\b",
    ]

    if any(re.search(p, text) for p in urgency_patterns):
        score += 20
        signals.append("Urgency or pressure tactics")
        warnings.append(
            "The message pressures the recipient to act quickly."
        )

    # 3. Account threats
    threat_patterns = [
        r"\baccount.{0,30}(blocked|suspended|disabled|closed)\b",
        r"\b(blocked|suspended|disabled).{0,30}account\b",
        r"\blose access\b",
    ]

    if any(re.search(p, text) for p in threat_patterns):
        score += 25
        signals.append("Account threat")
        warnings.append(
            "The message uses account suspension or access threats."
        )

    # 4. Unexpected rewards
    reward_patterns = [
        r"\bwon\b",
        r"\bwinner\b",
        r"\bprize\b",
        r"\bspecial reward\b",
        r"\bfree gift\b",
        r"\bclaim your reward\b",
        r"\bcashback\b",
        r"\blottery\b",
        r"\bguaranteed returns\b",
    ]

    if any(re.search(p, text) for p in reward_patterns):
        score += 20
        signals.append("Unexpected reward or financial claim")
        warnings.append(
            "The message contains an unexpected reward or financial offer."
        )

    # 5. Suspicious actions
    action_patterns = [
        r"\bclick here\b",
        r"\bclick the link\b",
        r"\bopen this link\b",
        r"\bverify now\b",
        r"\bclaim now\b",
        r"\bdownload immediately\b",
    ]

    if any(re.search(p, text) for p in action_patterns):
        score += 15
        signals.append("Suspicious call to action")
        warnings.append(
            "The message encourages immediate clicking or verification."
        )

    # 6. URL checks
    supplied_url = url.strip()

    shorteners = [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "shorturl.at",
        "is.gd",
        "cutt.ly",
    ]

    if supplied_url:
        try:
            parsed = urlsplit(supplied_url)
            hostname = (parsed.hostname or "").lower()

            if parsed.scheme not in ("http", "https") or not hostname:
                score += 15
                signals.append("Unusual URL format")
                warnings.append(
                    "The supplied URL has an unusual or incomplete format."
                )

            if any(
                hostname == domain or hostname.endswith("." + domain)
                for domain in shorteners
            ):
                score += 25
                signals.append("URL shortener detected")
                warnings.append(
                    "The URL uses a shortening service that hides "
                    "its final destination."
                )

            if hostname.startswith("xn--") or ".xn--" in hostname:
                score += 20
                signals.append("Encoded domain indicator")
                warnings.append(
                    "The domain uses encoded international characters."
                )

        except ValueError:
            score += 15
            signals.append("Invalid URL")
            warnings.append("The supplied URL could not be parsed.")

    # 7. Detect links inside messages
    embedded_links = re.findall(
        r"https?://[^\s<>\"']+|www\.[^\s<>\"']+",
        message,
        re.IGNORECASE
    )

    if embedded_links:
        signals.append("Link present in message")
        warnings.append(
            "The message contains a link whose destination "
            "has not been verified."
        )

    # 8. Calculate risk score
    score = min(score, 100)

    if score >= 65:
        category = "Potentially Fraudulent"
        status_class = "fraud"
        summary = (
            "Multiple high-risk indicators were detected. "
            "Treat this message or link with caution."
        )

    elif score >= 30:
        category = "Suspicious"
        status_class = "suspicious"
        summary = (
            "Potentially concerning indicators were detected. "
            "Verify the source before taking action."
        )

    else:
        category = "Safe"
        status_class = "safe"
        summary = (
            "Few known warning indicators were detected. "
            "This does not guarantee that the message is safe."
        )

    if not warnings:
        warnings.append(
            "No known warning patterns were detected by the current rules."
        )

    # 9. Safety recommendations
    recommendations = [
        "Never share passwords, OTPs, PINs or banking information.",
        "Verify requests through the organisation's official website or app.",
        "Avoid opening unexpected links or downloading unknown attachments.",
    ]

    if score >= 65:
        recommendations.insert(
            0,
            "Do not click links or make payments until independently verified."
        )

    # 10. Return analysis result
    return {
        "category": category,
        "status_class": status_class,
        "score": score,
        "summary": summary,
        "warnings": warnings,
        "recommendations": recommendations,
        "matched_signals": signals,
        "message": message.strip(),
        "url": supplied_url,
        "time": datetime.now().strftime("%d %b %Y, %I:%M %p"),
    }


initialize_state()

with st.sidebar:
    st.markdown("## 🛡️ SmartShield AI")
    st.caption("Digital threat awareness dashboard")
    st.markdown("---")
    page = st.radio("NAVIGATION", ["Home & Analyze", "Dashboard", "Analysis History"], label_visibility="visible")
    st.markdown("---")
    st.markdown("**Prototype status**")
    st.success("Frontend demo is active")
    st.caption("Analysis currently uses sample rules. AI/ML integration is not connected.")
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
                st.session_state.history.insert(0, result)
                st.success("Demo analysis completed.")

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
