import os
import sys

sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

import streamlit as st
from predict import score_url

st.set_page_config(page_title="Phishing URL Risk Checker", page_icon="🛡️")
st.title("🛡️ Phishing URL Risk Checker")
st.write(
    "Paste a URL to get a risk score from 0 to 100. The score combines a "
    "machine-learning model (XGBoost) with rule-based checks."
)

url = st.text_input("URL", placeholder="https://example.com/login")

if st.button("Check URL") and url.strip():
    r = score_url(url.strip())

    if r["level"] == "High":
        st.error(f"High risk: {r['risk_score']}/100")
    elif r["level"] == "Medium":
        st.warning(f"Medium risk: {r['risk_score']}/100")
    else:
        st.success(f"Low risk: {r['risk_score']}/100")
    st.progress(r["risk_score"] / 100)

    c1, c2 = st.columns(2)
    c1.metric("Model probability", f"{r['model_probability']}%")
    c2.metric("Rule score", f"{r['rule_score']}/100")

    st.subheader("Why")
    if r["reasons"]:
        for reason in r["reasons"]:
            st.write(f"- {reason}")
    else:
        st.write("No rule-based warning signs found.")

with st.expander("How is the score calculated?"):
    st.write(
        "Risk score = 70% model probability + 30% rule score. The model uses "
        "only domain-level features (subdomains, TLD, digits, hyphens, "
        "entropy). It does not visit the page, so treat the result as a "
        "warning signal, not a verdict."
    )
