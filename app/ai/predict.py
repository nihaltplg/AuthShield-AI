"""Optional prediction with a locally authenticated Random Forest."""
import math

from app.ai.artifacts import load_artifact
from app.ai.features import FEATURE_NAMES


def load_model(model_path=None):
    artifact = load_artifact(model_path)
    return artifact["model"] if artifact else None


def model_metadata(model_path=None):
    artifact = load_artifact(model_path)
    if artifact is None:
        return None
    model = artifact["model"]
    return {
        "tree_count": model.n_estimators,
        "class_count": model.n_classes_,
        "training_source": artifact["training_source"],
        "training_samples": artifact["training_samples"],
        "held_out_samples": artifact["held_out_samples"],
        "schema_version": artifact["schema_version"],
    }


def predict_event_class(features, model_path=None):
    result = predict_event(features, model_path, explain=False)
    return result["class"] if result else None


def predict_event(features, model_path=None, *, explain=True):
    model = load_model(model_path)
    if model is None:
        return None
    try:
        if features.keys() != set(FEATURE_NAMES):
            return None
        row = [[float(features[name]) for name in FEATURE_NAMES]]
        if not all(math.isfinite(value) for value in row[0]):
            return None
        probabilities = model.predict_proba(row)[0]
        index = max(range(len(probabilities)), key=probabilities.__getitem__)
        label = str(model.classes_[index])
        probability = float(probabilities[index])
        if not 0 <= probability <= 1:
            return None
        result = {"class": label, "probability": probability}
        if explain:
            from app.ai.explain import explain_prediction

            result["explanation"] = explain_prediction(features, label, model_path)
        return result
    except Exception:
        return None


def model_is_available(model_path=None):
    return load_model(model_path) is not None
