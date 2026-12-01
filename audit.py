"""Offline release inventory and source-derived integrity check."""
import ast
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
EXPECTED = {
    ".gitignore", "README.md", "PROVENANCE.json", "evidence_receipt.py",
    "criterion_oracles.py", "offline_engine.py", "demo.py", "audit.py",
    "tests/test_engine.py", "third_party/HERMES-LICENSE.txt",
}
ALLOWED_IMPORTS = {
    "__future__", "ast", "dataclasses", "decimal", "hashlib", "hmac", "json",
    "pathlib", "re", "typing", "unittest", "evidence_receipt",
    "criterion_oracles", "offline_engine", "demo",
}


def main():
    files = set()
    for path in ROOT.rglob("*"):
        rel = path.relative_to(ROOT)
        if ".git" in rel.parts:
            continue
        if path.is_symlink():
            raise SystemExit(f"unexpected symlink: {rel}")
        if path.is_file():
            files.add(rel.as_posix())
    if files != EXPECTED:
        raise SystemExit(f"inventory mismatch: extra={files - EXPECTED}, missing={EXPECTED - files}")
    provenance = json.loads((ROOT / "PROVENANCE.json").read_text(encoding="utf-8"))
    for name, row in provenance["files"].items():
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != row["export_sha256"]:
            raise SystemExit(f"source-derived digest mismatch: {name}")
    for name in sorted(files):
        if not name.endswith(".py"):
            continue
        tree = ast.parse((ROOT / name).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports = [n.name.split(".")[0] for n in node.names]
            elif isinstance(node, ast.ImportFrom):
                imports = [(node.module or "").split(".")[0]]
            else:
                continue
            if set(imports) - ALLOWED_IMPORTS:
                raise SystemExit(f"unexpected import in {name}: {imports}")
    print(f"PASS: {len(files)} allowlisted files, {len(provenance['files'])} source-derived digests, standard-library/local imports")


if __name__ == "__main__":
    main()
