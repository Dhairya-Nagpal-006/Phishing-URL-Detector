from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import joblib
import pandas as pd
import streamlit as st

from features import URL_ONLY_FEATURES, extract_url_features

MODEL_PATH = Path(__file__).resolve().parent / "phishing_model.joblib"

st.set_page_config(
    page_title="Phishing URL Detector | Threat Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# --- High-Polish SOC / Cybersecurity Dashboard Styling ---
st.markdown(
    """
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');

        html, body, [class*="css"] {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
        }
        code, pre, .mono {
            font-family: 'JetBrains Mono', monospace;
        }
        .block-container {
            padding-top: 1.6rem;
            padding-bottom: 3rem;
            max-width: 1180px;
        }

        /* Hero Banner */
        .hero-box {
            position: relative;
            padding: 1.75rem 2rem;
            border-radius: 18px;
            background:
                radial-gradient(circle at 85% 15%, rgba(56, 189, 248, 0.16), transparent 45%),
                radial-gradient(circle at 12% 90%, rgba(99, 102, 241, 0.14), transparent 45%),
                linear-gradient(135deg, rgba(15, 23, 42, 0.96), rgba(17, 24, 39, 0.94));
            border: 1px solid rgba(148, 163, 184, 0.2);
            box-shadow: 0 12px 32px rgba(0, 0, 0, 0.28);
            margin-bottom: 1.5rem;
        }
        .hero-top {
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 0.75rem;
        }
        .hero-title {
            font-size: 2rem;
            font-weight: 800;
            margin: 0;
            color: #f8fafc;
            letter-spacing: -0.025em;
        }
        .hero-sub {
            font-size: 0.96rem;
            color: #94a3b8;
            margin: 0.4rem 0 0 0;
        }
        .status-row {
            display: flex;
            flex-wrap: wrap;
            gap: 0.55rem;
            margin-top: 1rem;
        }
        .pill {
            display: inline-flex;
            align-items: center;
            gap: 0.4rem;
            padding: 0.28rem 0.75rem;
            border-radius: 999px;
            font-size: 0.76rem;
            font-weight: 600;
            letter-spacing: 0.02em;
        }
        .pill-cyan {
            background: rgba(56, 189, 248, 0.12);
            color: #7dd3fc;
            border: 1px solid rgba(56, 189, 248, 0.32);
        }
        .pill-green {
            background: rgba(34, 197, 94, 0.12);
            color: #86efac;
            border: 1px solid rgba(34, 197, 94, 0.32);
        }
        .pill-slate {
            background: rgba(148, 163, 184, 0.12);
            color: #cbd5e1;
            border: 1px solid rgba(148, 163, 184, 0.24);
        }
        .live-dot {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            background: #4ade80;
            box-shadow: 0 0 8px #4ade80;
        }

        /* Verdict Banner */
        .verdict-card {
            padding: 1.35rem 1.5rem;
            border-radius: 14px;
            border: 1px solid rgba(148, 163, 184, 0.18);
            box-shadow: 0 6px 20px rgba(0, 0, 0, 0.18);
            margin-top: 0.65rem;
            margin-bottom: 0.85rem;
        }
        .verdict-high {
            background: linear-gradient(135deg, rgba(239, 68, 68, 0.16), rgba(127, 29, 29, 0.12));
            border-left: 5px solid #ef4444;
        }
        .verdict-mod {
            background: linear-gradient(135deg, rgba(245, 158, 11, 0.16), rgba(120, 53, 15, 0.12));
            border-left: 5px solid #f59e0b;
        }
        .verdict-low {
            background: linear-gradient(135deg, rgba(34, 197, 94, 0.16), rgba(20, 83, 45, 0.12));
            border-left: 5px solid #22c55e;
        }
        .verdict-label {
            font-size: 0.72rem;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.09em;
            color: #cbd5e1;
            margin-bottom: 0.25rem;
        }
        .verdict-value {
            font-size: 1.75rem;
            font-weight: 800;
            margin: 0;
            letter-spacing: -0.02em;
            color: #f8fafc;
        }
        .verdict-meta {
            font-size: 0.82rem;
            color: #94a3b8;
            margin-top: 0.25rem;
        }

        /* Custom Gradient Gauge */
        .gauge-wrap {
            margin: 0.5rem 0 1.25rem 0;
        }
        .gauge-track {
            width: 100%;
            height: 12px;
            border-radius: 999px;
            background: rgba(148, 163, 184, 0.16);
            overflow: hidden;
            border: 1px solid rgba(148, 163, 184, 0.15);
        }
        .gauge-fill-high {
            height: 100%;
            border-radius: 999px;
            background: linear-gradient(90deg, #f97316, #ef4444);
        }
        .gauge-fill-mod {
            height: 100%;
            border-radius: 999px;
            background: linear-gradient(90deg, #eab308, #f59e0b);
        }
        .gauge-fill-low {
            height: 100%;
            border-radius: 999px;
            background: linear-gradient(90deg, #10b981, #22c55e);
        }
        .gauge-labels {
            display: flex;
            justify-content: space-between;
            font-size: 0.72rem;
            color: #64748b;
            margin-top: 0.3rem;
        }

        /* Stat Cards */
        .stat-grid {
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 0.85rem;
            margin: 0.6rem 0 1.2rem 0;
        }
        .stat-card {
            padding: 0.95rem 1.1rem;
            border-radius: 12px;
            background: rgba(30, 41, 59, 0.55);
            border: 1px solid rgba(148, 163, 184, 0.16);
            transition: transform 0.18s ease, border-color 0.18s ease;
        }
        .stat-card:hover {
            transform: translateY(-2px);
            border-color: rgba(56, 189, 248, 0.45);
        }
        .stat-title {
            font-size: 0.73rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: #94a3b8;
            margin-bottom: 0.25rem;
        }
        .stat-val {
            font-size: 1.35rem;
            font-weight: 700;
            color: #f8fafc;
        }

        /* URL Anatomy Card */
        .anatomy-box {
            padding: 0.95rem 1.15rem;
            border-radius: 12px;
            background: rgba(15, 23, 42, 0.7);
            border: 1px solid rgba(148, 163, 184, 0.16);
            margin-bottom: 1rem;
            display: flex;
            flex-wrap: wrap;
            gap: 1.25rem;
        }
        .anatomy-item {
            min-width: 110px;
        }
        .anatomy-k {
            font-size: 0.68rem;
            text-transform: uppercase;
            letter-spacing: 0.08em;
            color: #64748b;
        }
        .anatomy-v {
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.86rem;
            color: #e2e8f0;
            word-break: break-all;
        }

        /* Tabs polish */
        button[data-baseweb="tab"] {
            font-weight: 600;
            font-size: 0.94rem;
            padding: 0.55rem 1rem;
        }
    </style>
    """,
    unsafe_allow_html=True,
)


def clean_input_url(raw: str) -> str:
    text = str(raw).strip()
    md_match = re.search(r"\]\((https?://[^\s\)]+)\)", text)
    if md_match:
        return md_match.group(1)
    return text.strip("[]()<>\"' ")


@st.cache_resource
def load_model_bundle(path: Path):
    if not path.exists():
        return None
    obj = joblib.load(path)
    if isinstance(obj, dict) and "model" in obj:
        return obj
    return {"model_name": "legacy", "features": URL_ONLY_FEATURES, "model": obj}


def classify_verdict(proba: float) -> str:
    if proba >= 0.7:
        return "High Risk (Phishing)"
    if proba >= 0.4:
        return "Moderate Risk"
    return "Low Risk"


def is_ood_short_url(feats: dict[str, float | int]) -> bool:
    return (
        feats.get("URLLength", 0) < 25
        and feats.get("NoOfEqualsInURL", 0) == 0
        and feats.get("NoOfQMarkInURL", 0) == 0
    )


def init_state() -> None:
    if "scan_history" not in st.session_state:
        st.session_state["scan_history"] = []


init_state()
bundle = load_model_bundle(MODEL_PATH)
n_features = len(bundle.get("features") or URL_ONLY_FEATURES) if bundle else len(URL_ONLY_FEATURES)
model_name = bundle.get("model_name", "model").upper() if bundle else "HEURISTIC"

# --- Hero Header ---
st.markdown(
    f"""
    <div class="hero-box">
        <div class="hero-top">
            <div>
                <p class="hero-title">🛡️ Phishing URL Detector</p>
                <p class="hero-sub">Real-time Lexical Threat Analysis · ML Risk Scoring · Bulk CSV Auditing</p>
            </div>
        </div>
        <div class="status-row">
            <span class="pill pill-green"><span class="live-dot"></span> Engine Ready</span>
            <span class="pill pill-cyan">Model: {model_name}</span>
            <span class="pill pill-slate">{n_features} Lexical Features</span>
            <span class="pill pill-slate">Offline-Safe (No Network Hits)</span>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)


def score_urls(urls: list[str]) -> tuple[list[float], pd.DataFrame]:
    cleaned_urls = [clean_input_url(u) for u in urls]
    feat_rows = [extract_url_features(u) for u in cleaned_urls]
    df_feats = pd.DataFrame(feat_rows)

    if bundle is not None:
        model = bundle["model"]
        expected = bundle.get("features") or URL_ONLY_FEATURES
        missing_cols = [col for col in expected if col not in df_feats.columns]
        if missing_cols:
            st.warning(
                "Feature schema mismatch detected — missing columns were zero-filled: "
                + ", ".join(missing_cols)
            )
        X = df_feats.reindex(columns=expected, fill_value=0)
        probs = model.predict_proba(X)[:, 1].tolist()
        return [round(float(p), 4) for p in probs], df_feats

    probs = []
    for feats in feat_rows:
        score = (
            0.25 * feats.get("IsDomainIP", 0)
            + 0.20 * (1 - feats.get("IsHTTPS", 0))
            + 0.15 * min(feats.get("NoOfOtherSpecialCharsInURL", 0) / 8, 1)
            + 0.15 * min(feats.get("HasObfuscation", 0), 1)
            + 0.15 * min(max(feats.get("URLLength", 0) - 50, 0) / 100, 1)
            + 0.10 * min(feats.get("NoOfSubDomain", 0) / 3, 1)
        )
        probs.append(round(min(max(score, 0.0), 0.99), 4))
    return probs, df_feats


def color_verdict(val: str) -> str:
    if "High" in val:
        return "background-color: rgba(239,68,68,0.18); color: #fca5a5; font-weight: 600;"
    if "Moderate" in val:
        return "background-color: rgba(245,158,11,0.18); color: #fcd34d; font-weight: 600;"
    return "background-color: rgba(34,197,94,0.18); color: #86efac; font-weight: 600;"


# --- Sidebar: Presets & Risk Legend ---
with st.sidebar:
    st.markdown("### ⚡ Quick Test Presets")
    st.caption("Click any sample to autofill:")

    if st.button("🟢 Legit — Wikipedia", use_container_width=True):
        st.session_state["url_input"] = "https://www.wikipedia.org/wiki/Phishing"
    if st.button("🟢 Legit — Python.org", use_container_width=True):
        st.session_state["url_input"] = "https://www.python.org/downloads/"
    if st.button("🔴 Phishing — Fake PayPal", use_container_width=True):
        st.session_state["url_input"] = (
            "http://secure-paypal-verification-login.xyz/signin?user=12345&token=abc"
        )
    if st.button("🔴 Phishing — Raw IP Login", use_container_width=True):
        st.session_state["url_input"] = (
            "http://192.168.1.50/login-verify-update?account=confirm"
        )

    st.divider()
    st.markdown("### 🎯 Risk Thresholds")
    st.markdown(
        "- **Low Risk:** `< 40%`\n"
        "- **Moderate Risk:** `40% – 69%`\n"
        "- **High Risk (Phishing):** `≥ 70%`"
    )

    if st.session_state["scan_history"]:
        st.divider()
        if st.button("Clear Scan History", use_container_width=True):
            st.session_state["scan_history"] = []
            st.rerun()

    st.divider()
    st.caption(
        "Lexical-only ML scoring — no live DNS, WHOIS, or external reputation requests are made."
    )

# --- Main Tabs ---
tab_single, tab_bulk, tab_history = st.tabs(
    ["🔍 Single URL Scan", "📂 Bulk CSV Audit", "🕒 Recent Scans"]
)

with tab_single:
    col_in, col_btn = st.columns([5.2, 1.3], vertical_alignment="bottom")
    with col_in:
        url_input = st.text_input(
            "Target URL",
            key="url_input",
            placeholder="Paste any URL (e.g., https://www.wikipedia.org/wiki/Phishing)",
        )
    with col_btn:
        scan_clicked = st.button("Analyze URL", type="primary", use_container_width=True)

    if scan_clicked and url_input.strip():
        cleaned = clean_input_url(url_input)
        parsed = urlparse(cleaned if cleaned.startswith(("http://", "https://")) else f"https://{cleaned}")
        host = parsed.hostname or "-"
        tld = host.split(".")[-1] if "." in host else "-"
        path_val = parsed.path if parsed.path else "/"

        probs, df_feats = score_urls([cleaned])
        proba = probs[0]
        verdict = classify_verdict(proba)
        row_feats = df_feats.iloc[0].to_dict()

        # Save to session history
        st.session_state["scan_history"].insert(
            0,
            {
                "time": datetime.now().strftime("%H:%M:%S"),
                "url": cleaned,
                "risk_score": proba,
                "verdict": verdict,
            },
        )
        st.session_state["scan_history"] = st.session_state["scan_history"][:15]

        card_class = (
            "verdict-high" if proba >= 0.7 else "verdict-mod" if proba >= 0.4 else "verdict-low"
        )
        gauge_class = (
            "gauge-fill-high" if proba >= 0.7 else "gauge-fill-mod" if proba >= 0.4 else "gauge-fill-low"
        )
        verdict_icon = "🚨" if proba >= 0.7 else "⚠️" if proba >= 0.4 else "✅"

        c1, c2 = st.columns([2.2, 1])
        with c1:
            st.markdown(
                f"""
                <div class="verdict-card {card_class}">
                    <div class="verdict-label">Threat Verdict</div>
                    <p class="verdict-value">{verdict_icon} {verdict}</p>
                    <div class="verdict-meta">Evaluated offline via lexical feature extraction</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with c2:
            st.markdown(
                f"""
                <div class="verdict-card {card_class}">
                    <div class="verdict-label">Risk Score</div>
                    <p class="verdict-value">{proba * 100:.1f}%</p>
                    <div class="verdict-meta">Probability of phishing</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

        # Custom Gradient Risk Gauge
        pct = min(max(proba * 100.0, 1.5), 100.0)
        st.markdown(
            f"""
            <div class="gauge-wrap">
                <div class="gauge-track">
                    <div class="{gauge_class}" style="width: {pct:.1f}%;"></div>
                </div>
                <div class="gauge-labels">
                    <span>0% · Safe</span>
                    <span>40% · Moderate</span>
                    <span>70% · High Risk</span>
                    <span>100%</span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if is_ood_short_url(row_feats) and proba >= 0.7:
            st.warning(
                "Lexical OOD Warning: Short/clean URLs outside the PhiUSIIL training "
                "distribution can trigger false positives."
            )

        # URL Anatomy Strip
        st.markdown(
            f"""
            <div class="anatomy-box">
                <div class="anatomy-item">
                    <div class="anatomy-k">Scheme</div>
                    <div class="anatomy-v">{(parsed.scheme or 'https').upper()}</div>
                </div>
                <div class="anatomy-item">
                    <div class="anatomy-k">Host</div>
                    <div class="anatomy-v">{host}</div>
                </div>
                <div class="anatomy-item">
                    <div class="anatomy-k">TLD</div>
                    <div class="anatomy-v">.{tld}</div>
                </div>
                <div class="anatomy-item" style="flex: 1;">
                    <div class="anatomy-k">Path</div>
                    <div class="anatomy-v">{path_val}</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        # Key Signals Grid
        https_text = "Encrypted" if row_feats.get("IsHTTPS", 0) == 1 else "Plain HTTP"
        st.markdown(
            f"""
            <div class="stat-grid">
                <div class="stat-card">
                    <div class="stat-title">URL Length</div>
                    <div class="stat-val">{int(row_feats.get("URLLength", 0))} chars</div>
                </div>
                <div class="stat-card">
                    <div class="stat-title">Transport</div>
                    <div class="stat-val">{https_text}</div>
                </div>
                <div class="stat-card">
                    <div class="stat-title">Subdomains</div>
                    <div class="stat-val">{int(row_feats.get("NoOfSubDomain", 0))}</div>
                </div>
                <div class="stat-card">
                    <div class="stat-title">Digits / Equals</div>
                    <div class="stat-val">{int(row_feats.get("NoOfDegitsInURL", 0))} / {int(row_feats.get("NoOfEqualsInURL", 0))}</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        with st.expander("View Full Extracted Lexical Features", expanded=False):
            st.dataframe(df_feats, use_container_width=True, hide_index=True)

with tab_bulk:
    st.caption(
        "Upload a CSV containing a `url` column to batch-score links, inspect risk distribution, and export the report."
    )
    uploaded = st.file_uploader("Upload CSV file", type=["csv"])

    if uploaded is not None:
        bulk_df = pd.read_csv(uploaded)
        if "url" not in bulk_df.columns:
            st.error("CSV must contain a `url` column.")
        else:
            probs, df_feats = score_urls(bulk_df["url"].tolist())
            bulk_df["risk_score"] = probs
            bulk_df["verdict"] = [classify_verdict(p) for p in probs]
            bulk_df["ood_short_url_flag"] = [
                is_ood_short_url(row) for row in df_feats.to_dict(orient="records")
            ]

            total_urls = len(bulk_df)
            high_cnt = int((bulk_df["risk_score"] >= 0.7).sum())
            mod_cnt = int(
                ((bulk_df["risk_score"] >= 0.4) & (bulk_df["risk_score"] < 0.7)).sum()
            )
            low_cnt = int((bulk_df["risk_score"] < 0.4).sum())

            st.markdown(
                f"""
                <div class="stat-grid">
                    <div class="stat-card">
                        <div class="stat-title">Total Scanned</div>
                        <div class="stat-val">{total_urls}</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-title">High Risk</div>
                        <div class="stat-val" style="color:#f87171;">{high_cnt}</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-title">Moderate Risk</div>
                        <div class="stat-val" style="color:#fbbf24;">{mod_cnt}</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-title">Low Risk</div>
                        <div class="stat-val" style="color:#4ade80;">{low_cnt}</div>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

            verdict_counts = (
                bulk_df["verdict"]
                .value_counts()
                .reindex(
                    ["Low Risk", "Moderate Risk", "High Risk (Phishing)"], fill_value=0
                )
            )
            st.bar_chart(verdict_counts, height=220)

            styled_bulk = bulk_df.style.map(color_verdict, subset=["verdict"])
            st.dataframe(styled_bulk, use_container_width=True, hide_index=True)

            st.download_button(
                "Export Scan Report (CSV)",
                data=bulk_df.to_csv(index=False).encode("utf-8"),
                file_name="phishing_scan_report.csv",
                mime="text/csv",
                type="primary",
            )

with tab_history:
    if not st.session_state["scan_history"]:
        st.info("No URLs scanned yet in this session. Run a scan in **Single URL Scan**.")
    else:
        hist_df = pd.DataFrame(st.session_state["scan_history"])
        styled_hist = hist_df.style.map(color_verdict, subset=["verdict"])
        st.dataframe(styled_hist, use_container_width=True, hide_index=True)