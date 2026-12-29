# Phishing URL Detector & Threat Dashboard

A modular, offline-safe phishing URL detection and threat-auditing application built with **Python**, **scikit-learn**, and **Streamlit**. It extracts lexical URL features, scores individual or bulk CSV inputs using a serialized `LogisticRegression` pipeline (`StandardScaler` + `LogisticRegression(C=0.1)`), flags short-URL out-of-distribution (OOD) cases, and exports scan reports.

## Key Features

- **Single URL Threat Scanner:** SOC-styled Streamlit UI with dynamic risk gauge, URL anatomy breakdown (scheme, host, TLD, path), key lexical counters, session scan history, and sidebar presets.
- **Bulk CSV Audit & Export:** Batch-scores uploaded CSV files containing a `url` column, computes risk-tier counts and bar charts, flags `ood_short_url_flag`, and exports `phishing_scan_report.csv`.
- **Input Hygiene & Schema Guardrails:** Cleans accidental Markdown link pastes (`[text](url)`) and brackets, validates expected feature columns against the loaded `.joblib` bundle, and zero-fills missing columns with a UI warning.
- **Windows-Safe Runner (`run.bat`):** Bypasses `MSYS2` and `WindowsApps` Python conflicts, creates a persistent `.venv`, installs dependencies, trains the model if missing, and launches Streamlit.

## Project Structure

```text
Phishing URL Detector/
├── app.py              # Streamlit threat dashboard, single/bulk scoring, history & export
├── features.py         # 15-feature lexical URL extractor & input schema constants
├── train.py            # Dataset deduplication, train/test split, evaluation & joblib export
├── run.bat             # Windows launcher (MSYS2/WindowsApps-safe .venv bootstrap)
├── requirements.txt    # Python dependencies
├── .gitignore          # Excludes .venv, caches, joblib bundles, and CSV datasets
└── README.md           # Project documentation
```

![alt text](image.png)
![alt text](image-1.png)
![alt text](image-2.png)
![alt text](image-3.png)