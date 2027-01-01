import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Dummy credentials so unit tests never need live secrets or Groq access.
os.environ.setdefault("GROQ_API_KEY", "test-groq-key")
os.environ.setdefault("SENTINEL_API_KEYS", "test-sentinel-key")
os.environ.setdefault("SENTINEL_GATEWAY_KEY", "test-sentinel-key")
os.environ.setdefault("POLICY_SCORE_THRESHOLD", "0.16")
os.environ.setdefault("SQLITE_DIR", str(ROOT / "data"))
os.environ.setdefault("CHROMA_PERSIST_DIRECTORY", str(ROOT / "chroma_data"))
