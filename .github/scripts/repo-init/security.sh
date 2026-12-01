#!/usr/bin/env bash
set -euo pipefail
python3 -c 'from pathlib import Path; p=Path(".github/issue865-wrapper-data.txt"); assert p.read_text() == "synthetic\n"'
