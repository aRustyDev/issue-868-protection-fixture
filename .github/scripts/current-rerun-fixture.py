import os
import sys
if os.environ.get("RUNNER_OS") == "Windows" and os.environ.get("GITHUB_RUN_ATTEMPT") == "1":
    print("Intentional first-attempt Windows failure")
    sys.exit(1)
print("Synthetic fixture command passed")
