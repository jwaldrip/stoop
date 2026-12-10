"""Read a single matrix proof from a fresh store."""

import json


def read_proof(path):
    with open(path, encoding="utf-8") as source:
        collection = json.load(source)
    if not isinstance(collection, dict) or not isinstance(collection.get("proofs"), list):
        raise ValueError(f"{path}: expected a proof collection")
    if len(collection["proofs"]) != 1 or not isinstance(collection["proofs"][0], dict):
        raise ValueError(f"{path}: expected exactly one proof in collection")
    return collection["proofs"][0]
