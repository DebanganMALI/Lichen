#!/usr/bin/env python3
"""Regenerate the ML-KEM-512 known-answer vectors from NIST's ACVP repository.

    python3 tools/fetch_acvp_vectors.py

Writes crates/lichen-core/tests/vectors/ml_kem_512_acvp.json. The vectors are
NIST's own, filtered to ML-KEM-512 and flattened; nothing is modified.
"""
import json
import pathlib
import urllib.request

BASE = ("https://raw.githubusercontent.com/usnistgov/ACVP-Server/master"
        "/gen-val/json-files")
OUT = (pathlib.Path(__file__).resolve().parent.parent
       / "crates/lichen-core/tests/vectors/ml_kem_512_acvp.json")


def get(path):
    with urllib.request.urlopen(f"{BASE}/{path}", timeout=120) as r:
        return json.load(r)


def group(doc, **kw):
    for g in doc["testGroups"]:
        if all(g.get(k) == v for k, v in kw.items()):
            return g
    raise SystemExit(f"no test group matching {kw}")


def by_id(g):
    return {t["tcId"]: t for t in g["tests"]}


def main():
    kp = get("ML-KEM-keyGen-FIPS203/prompt.json")
    ke = get("ML-KEM-keyGen-FIPS203/expectedResults.json")
    ep = get("ML-KEM-encapDecap-FIPS203/prompt.json")
    ee = get("ML-KEM-encapDecap-FIPS203/expectedResults.json")

    out = {
        "source": "NIST ACVP-Server, gen-val/json-files, "
                  "ML-KEM-keyGen-FIPS203 and ML-KEM-encapDecap-FIPS203",
        "parameterSet": "ML-KEM-512",
    }

    g = group(kp, parameterSet="ML-KEM-512")
    x = by_id(group(ke, tgId=g["tgId"]))
    out["keygen"] = [
        {"tcId": t["tcId"], "d": t["d"], "z": t["z"], "ek": x[t["tcId"]]["ek"]}
        for t in g["tests"]
    ]

    g = group(ep, parameterSet="ML-KEM-512", function="encapsulation")
    x = by_id(group(ee, tgId=g["tgId"]))
    out["encap"] = [
        {"tcId": t["tcId"], "ek": t["ek"], "m": t["m"],
         "c": x[t["tcId"]]["c"], "k": x[t["tcId"]]["k"]}
        for t in g["tests"]
    ]

    g = group(ep, parameterSet="ML-KEM-512", function="decapsulation")
    x = by_id(group(ee, tgId=g["tgId"]))
    out["decap"] = [
        {"tcId": t["tcId"], "dk": t["dk"], "c": t["c"], "k": x[t["tcId"]]["k"]}
        for t in g["tests"]
    ]

    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", newline="\n") as f:
        json.dump(out, f, indent=1)

    print(f"{OUT}: keygen {len(out['keygen'])}, "
          f"encap {len(out['encap'])}, decap {len(out['decap'])}")


if __name__ == "__main__":
    main()
