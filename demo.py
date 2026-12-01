"""Deterministic, entirely synthetic evidence and tamper demonstration."""
from offline_engine import Scope, fixture_record, independent_verdict

PATH = "/fixture/report.json"
CRITERION = '{"type":"file_json_value","path":"/fixture/report.json","pointer":"/count","equals":2}'


def fixture_pair():
    a, b = Scope("root", "worker", "run-a", "call-a"), Scope("root", "verifier", "run-b", "call-b")
    # Public test vectors only: never use these keys in a real system.
    ka, kb = bytes(range(32)), bytes(reversed(range(32)))
    ra, ca = fixture_record(a, PATH, '{"count":2}', ka)
    rb, cb = fixture_record(b, PATH, '{"count":2}', kb)
    return (a, ra, ca, ka), (b, rb, cb, kb)


def main():
    first, second = fixture_pair()
    a, r, c, k = first
    tampered = (a, {**r, "result_bytes": r["result_bytes"] + 1}, c, k)
    mismatch = (a, r, c.replace("2", "3"), k)
    b, _, _, kb = second
    other_r, other_c = fixture_record(b, PATH, '{"count":3}', kb)
    cases = {
        "independent matching observations": (CRITERION, first, second),
        "tampered receipt": (CRITERION, tampered, second),
        "mismatched readback": (CRITERION, mismatch, second),
        "independent disagreement": (CRITERION, first, (b, other_r, other_c, kb)),
        "replayed observer": (CRITERION, first, first),
        "unsupported criterion": ("looks good", first, second),
    }
    expected = ["PASS", "FAIL", "FAIL", "FAIL", "FAIL", "UNVERIFIABLE"]
    for (name, args), verdict in zip(cases.items(), expected):
        actual = independent_verdict(*args)
        print(f"{name}: {actual}")
        if actual != verdict:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
