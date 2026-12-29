from __future__ import annotations

from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from features import URL_ONLY_FEATURES

BASE_DIR = Path(__file__).resolve().parent
DATA_PATH = BASE_DIR / "PhiUSIIL_Phishing_URL_Dataset.csv"
MODEL_OUT = BASE_DIR / "phishing_model.joblib"


def main() -> None:
    if not DATA_PATH.exists():
        raise FileNotFoundError(f"Dataset not found: {DATA_PATH}")

    df = pd.read_csv(DATA_PATH).drop_duplicates(subset=["URL"]).copy()
    # PhiUSIIL convention: label == 1 is legitimate, label == 0 is phishing.
    y = (df["label"] == 0).astype(int)
    X = df[URL_ONLY_FEATURES].fillna(0)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    candidates = {
        "logreg": Pipeline(
            [
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(C=0.1, max_iter=1000)),
            ]
        ),
        "rf": RandomForestClassifier(
            n_estimators=200,
            n_jobs=-1,
            random_state=42,
        ),
    }

    for name, model in candidates.items():
        model.fit(X_train, y_train)
        probs = model.predict_proba(X_test)[:, 1]
        auc = roc_auc_score(y_test, probs)
        preds = (probs >= 0.5).astype(int)
        print(f"\n=== {name.upper()} | ROC-AUC: {auc:.4f} ===")
        print(
            classification_report(
                y_test, preds, target_names=["Legitimate", "Phishing"]
            )
        )

    selected_name = "logreg"
    bundle = {
        "model_name": selected_name,
        "features": URL_ONLY_FEATURES,
        "model": candidates[selected_name],
    }
    joblib.dump(bundle, MODEL_OUT)
    print(f"\nSaved '{selected_name}' bundle -> {MODEL_OUT}")


if __name__ == "__main__":
    main()