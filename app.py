from flask import Flask, render_template, request, jsonify
import joblib
import re
import requests

app = Flask(__name__)

# Load ML model
model = joblib.load("model.pkl")


# Feature extraction
def extract_features(url):
    return [
        len(url),
        url.count('.'),
        1 if "https" in url else 0,
        1 if "@" in url else 0,
        url.count('-')
    ]


# 🔒 Google Safe Browsing API
def check_google_safe(url):
    API_KEY = "AIzaSyBXPd8i_qgYJr11NdxXbmyuoV68jhXqzqA"

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={API_KEY}"

    body = {
        "client": {
            "clientId": "phishing-detector",
            "clientVersion": "1.0"
        },
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }

    try:
        response = requests.post(endpoint, json=body)
        if response.status_code == 200:
            data = response.json()
            if "matches" in data:
                return True
    except:
        return False

    return False


# 🔍 Detection logic
def detect_url(url):
    features = extract_features(url)

    prediction = model.predict([features])[0]
    probability = model.predict_proba([features])[0]

    confidence = max(probability) * 100

    reasons = []
    risk_score = 0

    # 🌐 API Check
    if check_google_safe(url):
        reasons.append("🚨 Flagged by Google Safe Browsing")
        risk_score += 50

    # 🔍 Deep checks
    if re.match(r"(http[s]?://)?\d{1,3}(\.\d{1,3}){3}", url):
        reasons.append("❌ Uses IP address instead of domain")
        risk_score += 30

    if len(url) > 75:
        reasons.append("⚠️ URL is unusually long")
        risk_score += 20

    suspicious_words = ["login", "verify", "bank", "secure", "account", "update", "free", "bonus"]
    for word in suspicious_words:
        if word in url.lower():
            reasons.append(f"⚠️ Contains keyword: {word}")
            risk_score += 10

    if url.count('.') > 3:
        reasons.append("⚠️ Too many subdomains")
        risk_score += 15

    if "@" in url:
        reasons.append("❌ '@' symbol detected")
        risk_score += 30

    if "-" in url:
        reasons.append("⚠️ Hyphen in domain")
        risk_score += 10

    if not url.startswith("https"):
        reasons.append("❌ Not using HTTPS")
        risk_score += 25

    if "g00gle" in url or "paypa1" in url:
        reasons.append("❌ Fake domain detected")
        risk_score += 40

    # 🎯 Final decision
    if risk_score >= 50:
        result = "Phishing ❌"
        message = "High risk detected. This website is likely a phishing attempt."
    elif risk_score >= 25:
        result = "Suspicious ⚠️"
        message = "This website shows suspicious characteristics."
    else:
        result = "Safe ✅"
        message = "This website appears safe."

    return result, round(confidence, 2), reasons, risk_score, message


# Routes
@app.route('/')
def home():
    return render_template("index.html")


@app.route('/check', methods=['POST'])
def check():
    try:
        url = request.json['url']
        result, confidence, reasons, risk_score, message = detect_url(url)

        return jsonify({
            "result": result,
            "confidence": confidence,
            "reasons": reasons,
            "risk_score": risk_score,
            "message": message
        })

    except Exception as e:
        print("ERROR:", e)
        return jsonify({"error": str(e)})


if __name__ == '__main__':
   import os
port = int(os.environ.get("PORT", 5000))
app.run(host="0.0.0.0", port=port)