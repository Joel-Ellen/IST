"""Verify the public snapshots and reproduce the indoor location baseline."""
import csv
import hashlib
import io
import json
from pathlib import Path
import zipfile

import numpy as np

DATA = Path(__file__).resolve().parents[1] / "datasets/raw/public-reference"


def verify_snapshot(filename):
    path = DATA / filename
    manifest = json.loads((DATA / (filename + ".manifest.json")).read_text())
    if hashlib.sha256(path.read_bytes()).hexdigest() != manifest["sha256"]:
        raise ValueError(f"Snapshot checksum mismatch: {filename}")
    return path


def read_fingerprints(archive, split):
    with archive.open(f"UJIndoorLoc/{split}Data.csv") as stream:
        records = list(csv.DictReader(io.TextIOWrapper(stream, encoding="utf-8-sig")))
    columns = sorted(key for key in records[0] if key.startswith("WAP"))
    features = np.array([[row[key] for key in columns] for row in records], dtype=np.float32)
    features[features == 100] = -110
    labels = np.array([(row["BUILDINGID"], row["FLOOR"]) for row in records])
    return features, labels


def main():
    with verify_snapshot("known_exploited_vulnerabilities.csv").open(encoding="utf-8-sig", newline="") as stream:
        identifiers = [row["cveID"] for row in csv.DictReader(stream)]
    if len(set(identifiers)) != len(identifiers):
        raise ValueError("Duplicate CVE identifiers")
    with zipfile.ZipFile(verify_snapshot("ujiindoorloc.zip")) as archive:
        train, labels = read_fingerprints(archive, "training")
        validation, truth = read_fingerprints(archive, "validation")
    squared_norm = np.einsum("ij,ij->i", train, train)
    predictions = []
    for batch in np.array_split(validation, 20):
        distances = squared_norm - 2 * batch @ train.T
        predictions.extend(labels[distances.argmin(axis=1)])
    matches = np.asarray(predictions) == truth
    print(json.dumps(dict(unique_kev=len(identifiers), validation=len(truth),
                          building_correct=int(matches[:, 0].sum()),
                          building_floor_correct=int(matches.all(axis=1).sum()))))


if __name__ == "__main__":
    main()
