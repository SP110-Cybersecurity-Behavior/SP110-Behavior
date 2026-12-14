"""Verify the extracted release and replay the two-session VM demonstration offline."""
from pathlib import Path
import hashlib
import json
import sys


ROOT = Path(__file__).resolve().parent


def read(path):
    return json.loads((ROOT / path).read_bytes())


def check(ok, description):
    if not ok:
        raise ValueError(description)


def main():
    files = read("SHA256.json")
    for name, expected in files.items():
        path = (ROOT / name).resolve()
        check(path.is_relative_to(ROOT) and path.is_file(), f"Missing file: {name}")
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        check(actual == expected, f"Modified file: {name}")
    print(f"Verified {len(files)} listed files against SHA256.json.")

    import engine
    import model34

    model = model34.validate(read("Results/model.json"))
    capture = read("Live/capture.json")
    rows = engine.check_rows(capture["rows"])
    check(len(rows) == 2, "Expected two completed SSH sessions")
    decisions = model34.detect(model, rows)
    check(decisions == read("Live/report.json")["sessions"], "Replay mismatch")
    check([d["verdict"] for d in decisions] == ["Normal", "Alert"], "Unexpected verdict")
    differences = [i for i, (x, y) in enumerate(zip(*(r["operations"] for r in rows), strict=True), 1) if x != y]
    check(differences == [5, 9], "Unexpected operation changes")
    for item in decisions:
        print(f"SSH {item['session']}  {item['verdict']:6}  score {item['score']:.4f}  threshold {item['threshold']:.4f}")
    print("Both demonstration decisions reproduced. No VM connection was made.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError) as exc:
        sys.exit(f"Verification failed: {exc}")
