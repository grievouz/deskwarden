"""Summarize executable line coverage for app modules from SwiftPM's LLVM export."""
import json
import sys
from pathlib import Path

sources = Path("Sources").resolve()
modules = {}
with open(sys.argv[1], encoding="utf-8") as report:
    for entry in json.load(report)["data"]:
        for file in entry["files"]:
            path = Path(file["filename"]).resolve()
            if sources not in path.parents:
                continue
            module = path.relative_to(sources).parts[0]
            if module == "SocketHarness":
                continue
            lines = file["summary"]["lines"]
            counts = modules.setdefault(module, [0, 0])
            counts[0] += lines["covered"]
            counts[1] += lines["count"]

if not modules:
    sys.exit("No Deskwarden sources in Swift coverage report")
print("## Swift line coverage\n\n| Module | Lines covered | Coverage |\n|---|---:|---:|")
for name, (covered, total) in sorted(modules.items()):
    rate = f"{covered / total:.1%}" if total else "n/a"
    print(f"| {name} | {covered}/{total} | {rate} |")
