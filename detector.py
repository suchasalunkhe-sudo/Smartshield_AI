import os
import re
import joblib
from urllib.parse import urlparse

MODEL_PATH = "models/scam_model.joblib"

# Load the trained ML model
if not os.path.exists(MODEL_PATH):
    raise FileNotFoundError(
        "Trained model not found. Run train_model.py first."
    )

model = joblib.load(MODEL_PATH)


# Suspicious message indicators
SUSPICIOUS_WORDS = [
    "urgent", "immediately", "verify your account",
    "click here", "account blocked", "password",
    "otp", "bank details", "claim reward",
    "won a prize", "send money", "limited time",
    "suspended", "update kyc"
]

# Common URL shorteners
SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "rb.gy"
]


def check_url(url):
    """Check a URL for suspicious patterns without opening it."""

    reasons = []

    try:
        parsed = urlparse(url if "://" in url else "https://" + url)
        hostname = parsed.hostname or ""
        host = hostname.lower()

        if not host:
            return 0, ["Invalid or unrecognised URL format"]

        if parsed.scheme == "http":
            reasons.append("URL does not use HTTPS")

        if "@" in parsed.netloc:
            reasons.append("URL contains an @ symbol")

        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
            reasons.append("URL uses an IP address instead of a domain")

        if host in SHORTENERS:
            reasons.append("URL uses a link-shortening service")

        if host.startswith("xn--") or ".xn--" in host:
            reasons.append("URL contains a punycode domain")

        if len(host.split(".")) >= 5:
            reasons.append("URL has an unusually long subdomain structure")

        if any(word in host for word in ["secure-login", "verify-account"]):
            reasons.append("Domain contains suspicious login-related wording")

    except Exception:
        reasons.append("Could not properly parse the URL")

    score = min(len(reasons) * 20, 80)
    return score, reasons
def analyze_context(message):
    """
    Context-aware scam detection.
    Examines intent, urgency, impersonation,
    sensitive information requests and reward bait.
    """

    text = message.lower()
    signals = []
    context_score = 0

    # 1. Detect requests for sensitive information
    sensitive_patterns = [
        r"\b(send|share|provide|enter|submit|reveal|tell me)\b.{0,50}\b(otp|one time password|password|upi pin|pin|cvv|card number|bank details)\b",
        r"\b(otp|one time password|password|upi pin|cvv)\b.{0,40}\b(send|share|provide|enter|submit)\b"
    ]

    if any(re.search(pattern, text) for pattern in sensitive_patterns):
        signals.append("Request for sensitive information")
        context_score += 30

    # 2. Detect urgency and threats
    urgency_patterns = [
        r"\b(act now|immediately|urgent|final warning|last chance)\b",
        r"\b(account|card|service)\b.{0,35}\b(blocked|suspended|closed|deactivated)\b",
        r"\b(within|in)\s+\d+\s*(minutes?|hours?|days?)\b",
        r"\b(legal action|account will be blocked)\b"
    ]

    if any(re.search(pattern, text) for pattern in urgency_patterns):
        signals.append("Urgency or threat detected")
        context_score += 15

    # 3. Detect possible organisation impersonation
    organisation_patterns = [
        r"\b(bank|banking|customer care|customer support)\b",
        r"\b(government|tax department|income tax)\b",
        r"\b(courier|delivery company|electricity board)\b"
    ]

    action_patterns = [
        r"\b(click|verify|update|confirm|pay|share|provide|enter)\b"
    ]

    organisation_found = any(
        re.search(pattern, text) for pattern in organisation_patterns
    )
    action_found = any(
        re.search(pattern, text) for pattern in action_patterns
    )

    if organisation_found and action_found:
        signals.append("Possible organisation impersonation")
        context_score += 20

    # 4. Detect reward and prize bait
    reward_found = re.search(
        r"\b(won|winner|prize|lottery|cashback|free reward)\b",
        text
    )

    reward_action = re.search(
        r"\b(claim|collect|click|pay|fee|share|provide)\b",
        text
    )

    if reward_found and reward_action:
        signals.append("Possible fake reward or prize bait")
        context_score += 20

    # 5. Detect payment manipulation
    payment_found = re.search(
        r"\b(transfer money|send money|pay now|processing fee|"
        r"registration fee|refund fee)\b",
        text
    )

    if payment_found:
        signals.append("Potential payment manipulation")
        context_score += 20

    return min(context_score, 60), signals  

def analyze_message(message, input_type="message"):
    """
    Analyse a message or URL.

    Returns:
    category, risk_score, reasons, recommendation,
    ml_probability
    """

    message = str(message).strip()

    if not message:
        return {
            "category": "Suspicious",
            "risk_score": 0,
            "reasons": ["Please enter a message or URL"],
            "recommendation": "Enter content to analyse.",
            "ml_probability": 0
        }

    reasons = []

    context_score, context_signals = analyze_context(message)

    reasons.extend(context_signals)
    lower_text = message.lower()

    # Check suspicious words
    keyword_matches = [
        word for word in SUSPICIOUS_WORDS
        if word in lower_text
    ]

    keyword_score = min(len(keyword_matches) * 8, 24)

    if keyword_matches:
        reasons.append(
            "Suspicious language detected: " +
            ", ".join(keyword_matches)
        )

    # Extract URLs
    if input_type == "url":
        urls = [message]
    else:
        urls = re.findall(

    r"https?://[^\s]+|www\.[^\s]+",
          message,
          flags=re.IGNORECASE
        )

    url_score = 0

    for url in urls:
        current_score, url_reasons = check_url(url)
        url_score = max(url_score, current_score)
        reasons.extend(url_reasons)

    # ML prediction for message text
    ml_probability = 0.0

    if input_type == "message":
        ml_probability = float(
            model.predict_proba([message])[0][1]
        )

    # Combined prototype risk score
    if input_type == "url":
        risk_score = url_score + keyword_score
    else:
        risk_score = round(
        (ml_probability * 65) +
        keyword_score +
        (url_score * 0.35)
    )

    risk_score = max(0, min(100, risk_score))

    # Classification
    if risk_score >= 60:
        category = "Potentially Fraudulent"
        recommendation = (
            "Do not click links, share OTPs or provide "
            "banking details. Verify through official channels."
        )

    elif risk_score >= 30:
        category = "Suspicious"
        recommendation = (
            "Be cautious. Verify the sender independently "
            "before taking any action."
        )

    else:
        category = "Safe"
        recommendation = (
            "No major warning indicators were detected. "
            "Still verify the sender before trusting the content."
        )

    if not reasons:
        reasons.append("No major suspicious indicators detected")

    return {
        "category": category,
        "risk_score": risk_score,
        "reasons": reasons,
        "recommendation": recommendation,
        "ml_probability": round(ml_probability * 100, 2)
    }