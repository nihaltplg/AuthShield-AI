"""Deterministic synthetic sessions with disjoint feature groups across splits."""
import hashlib

import numpy as np

from app.ai.features import FEATURE_NAMES, WINDOW_SECONDS, window_features


NORMAL = "normal"
BRUTE_FORCE = "brute_force"
SPLITS = {"train": range(0, 65), "validation": range(65, 80),
          "evaluation": range(80, 95), "explanation": range(95, 100)}


def make_synthetic_dataset(samples_per_class=600, random_state=42, *, split="train"):
    if samples_per_class < 1 or split not in SPLITS:
        raise ValueError("Positive sample count and known dataset split required.")
    random = np.random.default_rng(np.random.SeedSequence(
        random_state, spawn_key=(tuple(SPLITS).index(split),),
    ))
    rows, labels = [], []
    seen = set()
    for label in (NORMAL, BRUTE_FORCE):
        accepted = 0
        for _ in range(max(10_000, samples_per_class * 400)):
            attack = label == BRUTE_FORCE
            scenario = int(random.integers(0, 3)) if attack else -1
            probability = float(random.uniform(0.65, 1.0) if attack else random.uniform(0.05, 0.45))
            events = [(0, 0, 0, bool(random.random() < probability))]
            for _ in range(int(random.integers(9, 100) if attack else random.integers(1, 35))):
                age = int(random.integers(0, 31 if scenario == 0 else 301))
                ip = int(random.integers(0, 12)) if scenario == 2 or not attack else 0
                user = 0 if scenario in (0, 2) else int(random.integers(0, 15))
                events.append((age, ip, user, bool(random.random() < probability)))
            row = []
            for scope in (1, 2):
                for window in WINDOW_SECONDS:
                    selected = [item for item in events if item[0] <= window and item[scope] == 0]
                    failures = sum(failed for _, _, _, failed in selected)
                    row.extend(window_features(
                        failures, len(selected) - failures, len({user for _, _, user, _ in selected}),
                        len({ip for _, ip, _, _ in selected}), window,
                    ))
            row = tuple(row)
            bucket = int.from_bytes(hashlib.sha256(repr(row).encode()).digest()[:4], "big") % 100
            if bucket not in SPLITS[split] or row in seen:
                continue
            seen.add(row)
            rows.append(row)
            labels.append(label)
            accepted += 1
            if accepted == samples_per_class:
                break
        else:
            raise ValueError(f"Could not generate enough unique {split} rows for {label}.")
    return np.asarray(rows, dtype=float), np.asarray(labels, dtype=str), FEATURE_NAMES
