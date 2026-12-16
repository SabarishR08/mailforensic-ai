"""
Single Page Application (SPA) integration utilities.

Provides helper functions for checking and serving the frontend React SPA static build.
"""

from pathlib import Path
from flask import send_from_directory

dist_dir = Path(__file__).resolve().parent.parent / "frontend" / "dist"


def spa_enabled():
    """Check if the SPA static dist directory exists."""
    return dist_dir.exists()


def spa_index():
    """Serve the main index.html for SPA routing."""
    return send_from_directory(dist_dir, "index.html")


def spa_assets(filename):
    """Serve static asset files for the SPA."""
    return send_from_directory(dist_dir / "assets", filename)
