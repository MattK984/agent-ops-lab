import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))  # lets tests `import support`
# no network in tests, whatever the shell sets
os.environ["LANGSMITH_TRACING"] = os.environ["LANGCHAIN_TRACING_V2"] = "false"
