import json
import numpy as np
import pandas as pd
from sklearn.pipeline import Pipeline
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import OneHotEncoder
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score, average_precision_score, recall_score, precision_score, confusion_matrix

def run_temporal_split_experiment():
    print("=== Running Time-Based (Temporal) Split Validation Experiment ===")
    
    df_tr = pd.read_csv("data/processed/ml/ml_train.csv")
    df_te = pd.read_csv("data/processed/ml/ml_test.csv")
    df_all = pd.concat([df_tr, df_te], ignore_index=True)
    
    df_all["pub_date"] = pd.to_datetime(df_all["published_date"])
    df_all["pub_month"] = df_all["pub_date"].dt.month
    
    # Train: Months 1 to 10 (January to October 2025) ~ 81.2%
    # Test: Months 11 to 12 (November to December 2025) ~ 18.8%
    train_mask = df_all["pub_month"] <= 10
    test_mask = df_all["pub_month"] >= 11
    
    df_train_temp = df_all[train_mask].copy()
    df_test_temp = df_all[test_mask].copy()
    
    features = [
        "cvss_base_score", "attack_vector", "attack_complexity",
        "privileges_required", "user_interaction", "primary_cwe", "primary_owasp_category"
    ]
    numeric_features = ["cvss_base_score"]
    categorical_features = [
        "attack_vector", "attack_complexity", "privileges_required",
        "user_interaction", "primary_cwe", "primary_owasp_category"
    ]
    
    X_train = df_train_temp[features]
    y_train = df_train_temp["known_exploitation"].values
    
    X_test = df_test_temp[features]
    y_test = df_test_temp["known_exploitation"].values
    
    print(f"Temporal Training Partition (Jan - Oct 2025): {len(df_train_temp)} rows, {int(np.sum(y_train))} positives ({np.mean(y_train)*100:.3f}%)")
    print(f"Temporal Test Partition     (Nov - Dec 2025): {len(df_test_temp)} rows, {int(np.sum(y_test))} positives ({np.mean(y_test)*100:.3f}%)")
    
    preprocessor = ColumnTransformer(
        transformers=[
            ("num", SimpleImputer(strategy="median"), numeric_features),
            ("cat", OneHotEncoder(handle_unknown="ignore"), categorical_features),
        ]
    )
    
    pipeline = Pipeline(
        steps=[
            ("preprocessor", preprocessor),
            ("classifier", LogisticRegression(
                class_weight="balanced",
                solver="lbfgs",
                max_iter=3000,
                random_state=42
            )),
        ]
    )
    
    pipeline.fit(X_train, y_train)
    
    probs = pipeline.predict_proba(X_test)[:, 1]
    preds = (probs >= 0.5).astype(int)
    
    roc = roc_auc_score(y_test, probs)
    pr = average_precision_score(y_test, probs)
    rec = recall_score(y_test, preds, zero_division=0)
    prec = precision_score(y_test, preds, zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y_test, preds).ravel()
    
    results = {
        "split_method": "Temporal Forward-in-Time Cutoff (Train: Jan-Oct 2025, Test: Nov-Dec 2025)",
        "train_rows": len(df_train_temp),
        "train_positives": int(np.sum(y_train)),
        "test_rows": len(df_test_temp),
        "test_positives": int(np.sum(y_test)),
        "roc_auc": round(float(roc), 4),
        "pr_auc": round(float(pr), 4),
        "recall": round(float(rec) * 100, 2),
        "precision": round(float(prec) * 100, 2),
        "tp": int(tp),
        "fp": int(fp),
        "fn": int(fn),
        "tn": int(tn)
    }
    
    print("\nTemporal Test Evaluation Results:")
    print(f"  ROC-AUC  : {roc:.4f}")
    print(f"  PR-AUC   : {pr:.4f}")
    print(f"  Recall   : {rec*100:.2f}% ({tp}/{tp+fn})")
    print(f"  Precision: {prec*100:.2f}% ({tp}/{tp+fp})")
    print(f"  TP={tp}, FP={fp}, FN={fn}, TN={tn}")
    
    out_json = "analysis/temporal_split_results.json"
    with open(out_json, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\nSaved to {out_json}")

if __name__ == "__main__":
    run_temporal_split_experiment()
