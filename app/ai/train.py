"""Train and sign a Random Forest using disjoint synthetic groups."""
import argparse
from pathlib import Path
from time import perf_counter

from app.ai.artifacts import model_path, signing_key, write_artifact
from app.ai.features import FEATURE_NAMES, SCHEMA_VERSION
from app.ai.synthetic_data import make_synthetic_dataset


def train_model(output_path=None, samples_per_class=800, random_state=42):
    from sklearn import __version__ as sklearn_version
    from sklearn.ensemble import RandomForestClassifier

    path = model_path(output_path)
    key = signing_key()
    features, labels, names = make_synthetic_dataset(samples_per_class, random_state, split="train")
    validation, validation_labels, validation_names = make_synthetic_dataset(
        max(1, samples_per_class // 4), random_state, split="validation",
    )
    if names != FEATURE_NAMES or validation_names != FEATURE_NAMES:
        raise ValueError("Training feature schema mismatch.")
    model = RandomForestClassifier(n_estimators=200, min_samples_leaf=2, class_weight="balanced",
                                   random_state=random_state, n_jobs=-1)
    started = perf_counter()
    model.fit(features, labels)
    fit_seconds = perf_counter() - started
    write_artifact(path, {
        "model": model,
        "schema_version": SCHEMA_VERSION,
        "sklearn_version": sklearn_version,
        "feature_names": FEATURE_NAMES,
        "training_source": "synthetic_labeled",
        "training_samples": len(features),
        "held_out_samples": len(validation),
        "fit_seconds": fit_seconds,
        "random_state": random_state,
        "training_distribution": {str(label): int((labels == label).sum()) for label in model.classes_},
        "validation_distribution": {str(label): int((validation_labels == label).sum()) for label in model.classes_},
        "validation_accuracy": float(model.score(validation, validation_labels)),
    }, key)
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--samples-per-class", type=int, default=800)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    print(f"Trained model saved to {train_model(args.output, args.samples_per_class, args.seed)}")
