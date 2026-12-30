"""Shared pytest setup: keep all on-disk state inside a temporary directory."""

from __future__ import annotations

import os
import tempfile

os.environ.setdefault("ZT_DATA_DIR", tempfile.mkdtemp(prefix="zt_reprolab_test_"))
os.environ.setdefault("ZT_SANDBOX_DISABLE_NETNS", "0")
