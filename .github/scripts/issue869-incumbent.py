from pathlib import Path

p = Path("docs/issue869-incumbent.txt")
value = p.read_text().strip() if p.exists() else "pass"
assert value == "pass", "synthetic incumbent rejected marker"
print("PASS: synthetic incumbent")
