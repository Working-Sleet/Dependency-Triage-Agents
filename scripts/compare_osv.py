"""Check that batched OSV lookups match one-at-a-time lookups for a repo's PyPI pins.

    python scripts/compare_osv.py C:\\path\\to\\repo

Free: OSV needs no key, and nothing here calls Claude. Makes one /v1/query request per
package (slow on big repos) plus a few /v1/querybatch requests. Exit code 0 means they match.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx  # noqa: E402

from triage_agent import manifests, sources  # noqa: E402


def main(argv: list[str]) -> int:
    if len(argv) != 1 or not Path(argv[0]).is_dir():
        print("usage: python scripts/compare_osv.py <repo_path>", file=sys.stderr)
        return 2
    deps = [d for d in manifests.scan(Path(argv[0]).resolve()) if d.ecosystem == "PyPI" and d.version]
    pairs = list(dict.fromkeys((d.name, d.version) for d in deps))
    print(f"{len(pairs)} pinned/ranged PyPI packages")
    with httpx.Client(follow_redirects=True) as client:
        t = time.time()
        batch = sources.query_osv_batch(pairs, client)
        tb = time.time() - t
        t = time.time()
        single = {p: sources.query_osv(p[0], p[1], client) for p in pairs}
        ts = time.time() - t
    diffs = [(p, sorted(set(single[p]) ^ set(batch[p]))) for p in pairs if set(single[p]) != set(batch[p])]
    print(f"batched:       {sum(map(len, batch.values()))} vuln IDs in {tb:.1f}s")
    print(f"one at a time: {sum(map(len, single.values()))} vuln IDs in {ts:.1f}s")
    for (name, version), ids in diffs:
        print(f"  MISMATCH {name}=={version}: {', '.join(ids)}")
    print("MATCH: batched and one-at-a-time results are identical" if not diffs
          else f"{len(diffs)} package(s) differ")
    return 1 if diffs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
