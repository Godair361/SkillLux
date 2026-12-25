#!/usr/bin/env python3
"""Launch SkillLux locally in one command (pure Python stdlib, zero deps)."""
import argparse
from skilllux.server import serve

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SkillLux — Local AI Skill preflight security report")
    parser.add_argument("--port", type=int, default=8765, help="Local port (default: 8765)")
    parser.add_argument("--open", action="store_true", help="Open browser automatically")
    args = parser.parse_args()
    serve(host="127.0.0.1", port=args.port, open_browser=args.open)
