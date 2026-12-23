import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))  # lets tests `import support`
os.environ["LANGSMITH_TRACING"] = (
    "false"  # no network in tests, whatever the shell sets
)
