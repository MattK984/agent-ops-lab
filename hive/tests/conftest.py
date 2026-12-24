import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
# lets tests `import sample_hive`, and the sample `import sample_documents` from the document triage
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "agents" / "doc_triage" / "tests")]
os.environ["LANGSMITH_TRACING"] = "false"  # no network, whatever the shell sets
