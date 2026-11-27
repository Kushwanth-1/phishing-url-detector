import streamlit as st
from detector import check_url

st.set_page_config(page_title="Phishing URL Detector", page_icon="🎣")
st.title("🎣 Phishing URL Detector")
st.caption("Checks a link using an allowlist, an XGBoost model and security rules. "
           "The link is **never opened** — only its text is analysed.")

url = st.text_input("Paste a URL", placeholder="https://example.com/login")

if st.button("Check URL", type="primary") and url.strip():
    r = check_url(url)

    if r["verdict"] == "PHISHING":
        st.error("🚨 **PHISHING** — do not enter any details on this site.")
    elif r["verdict"] == "CAUTION":
        st.warning("⚠️ **CAUTION** — hosted on a free platform. Only continue if you trust the sender.")
    else:
        st.success("✅ **SAFE** — no strong phishing signals found.")

    col1, col2 = st.columns(2)
    col1.metric("Phishing probability",
                "—" if r["source"] == "allowlist" else f"{r['probability']:.1%}")
    col2.metric("Decided by", "Known-good list" if r["source"] == "allowlist" else "ML model")
    st.write(f"**Host analysed:** `{r['host']}`")

    if r["flags"]:
        st.subheader("Red flags")
        for flag in r["flags"]:
            st.write(f"- {flag}")

with st.expander("How it works & limitations"):
    st.markdown("""
1. **Allowlist** – the top 10,000 domains (Tranco list), excluding free-hosting platforms.
2. **ML model** – XGBoost trained on 219k unique hostnames (PhiUSIIL dataset):
   85.5% accuracy, 94.6% precision, 66% recall on phishing.
3. **Rules** – free hosting alone → CAUTION; with a brand name or phishing keyword → PHISHING.

**Limitations:** looks at the hostname only (not the path or page content); can miss phishing
on normal-looking or hacked domains; trusts every page on an allowlisted domain.
""")
