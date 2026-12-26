"""PyInstaller entry point — imports absolutely, then delegates to package CLI."""
import sys
from corpus_scan.cli import main
sys.exit(main())
