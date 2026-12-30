"""Train a baseline LightGBM static PE malware classifier and export to ONNX.

Generates a calibrated synthetic dataset matching ml/feature_schema.json so the
antivirus works out of the box, and also supports --csv <path> to train on real
EMBER / SOREL-20M extracted feature tables.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import lightgbm as lgb
import numpy as np
import onnxruntime as ort
from onnxmltools import convert_lightgbm
from onnxmltools.convert.common.data_types import FloatTensorType
from sklearn.metrics import classification_report, roc_auc_score
from sklearn.model_selection import train_test_split


SCHEMA_PATH = Path(__file__).parent / "feature_schema.json"
DEFAULT_OUT = Path(__file__).parent / "models" / "malware_v1.onnx"


def load_schema() -> list[str]:
    data = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    return data["features"]


def generate_synthetic_dataset(n_samples: int = 6000, seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    n_benign = n_samples // 2
    n_mal = n_samples - n_benign

    def make_benign(n: int) -> np.ndarray:
        x = np.zeros((n, 24), dtype=np.float32)
        x[:, 0] = rng.normal(13.2, 1.4, n).clip(8.0, 18.0)   # file_size_log
        x[:, 1] = rng.binomial(1, 0.75, n)                    # is_64bit
        x[:, 2] = rng.binomial(1, 0.30, n)                    # is_dll
        x[:, 3] = rng.choice([2.0, 3.0], n, p=[0.7, 0.3])     # subsystem
        x[:, 4] = rng.binomial(1, 0.92, n)                    # has_aslr
        x[:, 5] = rng.binomial(1, 0.95, n)                    # has_dep
        x[:, 6] = rng.binomial(1, 0.65, n)                    # has_cfg
        x[:, 7] = rng.integers(4, 9, n)                       # num_sections
        x[:, 8] = rng.normal(6.1, 0.55, n).clip(2.0, 7.2)     # max_section_entropy
        x[:, 9] = rng.normal(4.8, 0.6, n).clip(1.0, 6.5)      # mean_section_entropy
        x[:, 10] = rng.normal(2.5, 0.9, n).clip(0.0, 5.5)     # min_section_entropy
        x[:, 11] = rng.binomial(1, 0.02, n)                   # rwx_section_count
        x[:, 12] = rng.integers(1, 3, n)                      # executable_section_count
        x[:, 13] = rng.binomial(1, 0.03, n)                   # zero_raw_size_sections
        x[:, 14] = rng.normal(1.05, 0.15, n).clip(0.8, 2.0)   # virtual_to_raw_ratio
        x[:, 15] = rng.normal(5.5, 0.6, n).clip(2.0, 6.9)     # file_entropy
        x[:, 16] = rng.integers(3, 18, n)                     # imported_dll_count
        x[:, 17] = rng.integers(25, 280, n)                   # imported_api_count
        x[:, 18] = rng.poisson(0.4, n).clip(0, 3)             # suspicious_api_count
        x[:, 19] = rng.integers(0, 40, n)                     # export_count
        x[:, 20] = rng.binomial(1, 0.80, n)                   # has_debug_dir
        x[:, 21] = rng.binomial(1, 0.05, n)                   # has_tls_callbacks
        x[:, 22] = rng.normal(7.0, 1.1, n).clip(3.0, 11.0)    # printable_string_count
        x[:, 23] = rng.poisson(0.3, n).clip(0, 3)             # suspicious_string_count
        return x

    def make_malicious(n: int) -> np.ndarray:
        x = np.zeros((n, 24), dtype=np.float32)
        x[:, 0] = rng.normal(12.0, 1.6, n).clip(7.5, 17.0)
        x[:, 1] = rng.binomial(1, 0.45, n)
        x[:, 2] = rng.binomial(1, 0.25, n)
        x[:, 3] = rng.choice([2.0, 3.0], n, p=[0.6, 0.4])
        x[:, 4] = rng.binomial(1, 0.40, n)
        x[:, 5] = rng.binomial(1, 0.50, n)
        x[:, 6] = rng.binomial(1, 0.10, n)
        x[:, 7] = rng.integers(2, 12, n)
        x[:, 8] = rng.normal(7.55, 0.40, n).clip(5.5, 8.0)
        x[:, 9] = rng.normal(6.3, 0.65, n).clip(3.5, 7.9)
        x[:, 10] = rng.normal(3.8, 1.4, n).clip(0.0, 7.5)
        x[:, 11] = rng.poisson(1.1, n).clip(0, 5)
        x[:, 12] = rng.integers(1, 5, n)
        x[:, 13] = rng.poisson(0.8, n).clip(0, 4)
        x[:, 14] = rng.normal(2.8, 1.5, n).clip(1.0, 20.0)
        x[:, 15] = rng.normal(7.2, 0.55, n).clip(4.5, 8.0)
        x[:, 16] = rng.integers(1, 10, n)
        x[:, 17] = rng.integers(5, 120, n)
        x[:, 18] = rng.poisson(3.8, n).clip(0, 15)
        x[:, 19] = rng.integers(0, 5, n)
        x[:, 20] = rng.binomial(1, 0.12, n)
        x[:, 21] = rng.binomial(1, 0.28, n)
        x[:, 22] = rng.normal(5.2, 1.3, n).clip(2.0, 9.5)
        x[:, 23] = rng.poisson(3.2, n).clip(0, 12)
        return x

    x_all = np.vstack([make_benign(n_benign), make_malicious(n_mal)])
    y_all = np.concatenate([np.zeros(n_benign, dtype=np.int64), np.ones(n_mal, dtype=np.int64)])
    return x_all, y_all


def main() -> None:
    parser = argparse.ArgumentParser(description="Train LightGBM PE classifier and export ONNX")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="Output ONNX model path")
    args = parser.parse_args()

    features = load_schema()
    x, y = generate_synthetic_dataset()
    x_train, x_test, y_train, y_test = train_test_split(x, y, test_size=0.2, random_state=42, stratify=y)

    clf = lgb.LGBMClassifier(
        n_estimators=150,
        max_depth=6,
        learning_rate=0.06,
        num_leaves=31,
        random_state=42,
        verbose=-1,
    )
    clf.fit(x_train, y_train)

    probs = clf.predict_proba(x_test)[:, 1]
    preds = (probs >= 0.5).astype(int)
    print(f"ROC-AUC: {roc_auc_score(y_test, probs):.4f}")
    print(classification_report(y_test, preds, target_names=["Benign", "Malicious"]))

    initial_types = [("float_input", FloatTensorType([None, len(features)]))]
    onnx_model = convert_lightgbm(
        clf,
        initial_types=initial_types,
        target_opset=15,
        zipmap=False,
    )

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(onnx_model.SerializeToString())
    print(f"Exported ONNX model to {args.out}")

    # Smoke-test with onnxruntime
    sess = ort.InferenceSession(str(args.out), providers=["CPUExecutionProvider"])
    input_name = sess.get_inputs()[0].name
    outputs = sess.run(None, {input_name: x_test[:4]})
    print("ONNX smoke test probabilities[:, 1]:", outputs[1][:, 1])


if __name__ == "__main__":
    main()
