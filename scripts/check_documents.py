import argparse
import os
from collections import defaultdict

import joblib
import numpy as np

from agents.static_feature_extractor import (
    DOC_PASSIVE_MAX_SCORE, DocumentFeatureExtractor, get_doc_feature_names,
    office_has_active_content
)

ALERT = 0.70


def main():
    parser =  argparse.ArgumentParser()
    parser.add_argument("folder")
    parser.add_argument("--model-dir", default="data/models/EDR/windows")
    parser.add_argument("--show-names", action="store_true", help="Also print the files that alert")
    args = parser.parse_args()

    model = joblib.load(f"{args.model_dir}/doc_model.pkl")
    scaler = joblib.load(f"{args.model_dir}/doc_scaler.pkl")
    extractor, names = DocumentFeatureExtractor(), get_doc_feature_names()
    positive = list(model.classes_).index(1)
    totals = defaultdict(lambda: [0, 0, 0])

    for root, _dirs, files in os.walk(args.folder):
        for file_name in files:
            path = os.path.join(root, file_name)
            features = extractor.extract_features(path)
            if features is None:
                continue
            values = scaler.transform(np.array([[features.get(name, 0.0) for name in names]]))
            score = float(model.predict_proba(values)[0][positive])
            final = score
            if score > DOC_PASSIVE_MAX_SCORE and not office_has_active_content(path):
                final = DOC_PASSIVE_MAX_SCORE
            row = totals[os.path.splitext(file_name)[1].lower() or "(none)"]
            row[0] += 1
            row[1] += score >= ALERT
            row[2] += final >= ALERT
            if args.show_names and final >= ALERT:
                print(f"{final:.2f}  {path}")

    print(f"{'type':8}{'files':>8}{'model':>8}{'sensor':>8}")
    for extension, (count, model_alerts, sensor_alerts) in sorted(totals.items()):
        print(f"{extension:8}{count:>8}{model_alerts:>8}{sensor_alerts:>8}")


if __name__ == "__main__":
    main()