"""Sync website content from the repository to the static site.

This script copies selected markdown and configuration files from the
repository into the website/ directory, applying any necessary
transformations for the static site generator.
"""

from __future__ import annotations

import argparse
import shutil
from pathlib import Path


def sync_docs(src: Path, dest: Path) -> None:
    """Copy documentation files, rewriting relative links if needed."""
    dest.mkdir(parents=True, exist_ok=True)
    for item in src.rglob("*"):
        if item.is_file() and item.suffix in {".md", ".rst"}:
            rel = item.relative_to(src)
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            content = item.read_text(encoding="utf-8")
            # Simple rewrite of repo-relative links to site-relative.
            content = content.replace("(../", "(/docs/")
            target.write_text(content, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source",
        type=Path,
        default=Path("docs"),
        help="Source documentation directory",
    )
    parser.add_argument(
        "--dest",
        type=Path,
        default=Path("website/content/docs"),
        help="Destination directory under the website",
    )
    args = parser.parse_args()
    sync_docs(args.source, args.dest)
    print(f"Synced docs from {args.source} to {args.dest}")


if __name__ == "__main__":
    main()
