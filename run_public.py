#!/usr/bin/env python3
"""Repo-root wrapper for flying_mcp.tunnel (works from a plain checkout)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from flying_mcp.tunnel import main  # noqa: E402

if __name__ == '__main__':
    sys.exit(main())
