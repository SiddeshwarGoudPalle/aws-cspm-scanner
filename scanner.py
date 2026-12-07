"""Thin CLI wrapper: python scanner.py [--profile NAME] [--region R] [--output F]."""
import sys

from cspm_scanner.cli import main

if __name__ == "__main__":
    sys.exit(main())
