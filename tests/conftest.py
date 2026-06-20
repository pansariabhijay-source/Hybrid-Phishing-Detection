import os
import pytest

os.environ.setdefault("ENVIRONMENT", "test")
os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///./test.db")
os.environ.setdefault("REDIS_URL", "")
os.environ.setdefault("VIRUSTOTAL_API_KEY", "")
os.environ.setdefault("GOOGLE_SAFE_BROWSING_API_KEY", "")
os.environ.setdefault("ANTHROPIC_API_KEY", "")
