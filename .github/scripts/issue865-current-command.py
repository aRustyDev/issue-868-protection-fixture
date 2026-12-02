from pathlib import Path

value = int(Path("src/issue869-value.txt").read_text().strip())
assert value % 2 == 0, "fixture value must be even"
print("PASS: fixture value is even")
