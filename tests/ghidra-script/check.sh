#!/bin/sh
# Compile and run src/decompile/RekitDecompile.java against stand-in Ghidra
# classes (same method signatures, fake program at Ghidra's PIE base 0x100000).
# Catches syntax and logic errors without a Ghidra install. Needs a JDK.
set -e
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -r "$here/ghidra" "$here/Harness.java" "$here/../../src/decompile/RekitDecompile.java" "$work/"
cd "$work"
javac -Xlint:all -d out $(find . -name '*.java')
java -cp out Harness "$here/request.tsv" response.json
python3 - response.json <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
got = [(f["addr"], f["name"], f["error"]) for f in d["functions"]]
want = [("0x9999", None, "no function at this address"), ("0x1149", "add_points", None), ("0x1168", "main", "timeout")]
assert d["delta"] == "0x100000", d["delta"]
assert got == want, got
print("RekitDecompile.java OK:", len(got), "functions, delta", d["delta"])
PY
