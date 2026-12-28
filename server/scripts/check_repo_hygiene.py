#!/usr/bin/env python3
"""Repository hygiene guardrail for CI.

Fails if any Git-tracked file in the repository:
  1. Matches an ELF or Mach-O executable binary signature.
  2. Matches the local test JWT filename pattern (`test_token_*.txt`).
  3. Exceeds the maximum allowed file size (default: 5 MiB).
"""

from __future__ import annotations

import argparse
from fnmatch import fnmatch
from pathlib import Path
import struct
import subprocess
import sys


DEFAULT_MAX_BYTES = 5 * 1024 * 1024  # 5 MiB

ELF_MAGIC = b"\x7fELF"
MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce": "Mach-O 32-bit (big-endian)",
    b"\xce\xfa\xed\xfe": "Mach-O 32-bit (little-endian)",
    b"\xfe\xed\xfa\xcf": "Mach-O 64-bit (big-endian)",
    b"\xcf\xfa\xed\xfe": "Mach-O 64-bit (little-endian)",
}
MACHO_FAT_MAGICS = {
    b"\xca\xfe\xba\xbe": (">I", "Mach-O universal/fat 32-bit (big-endian)"),
    b"\xbe\xba\xfe\xca": ("<I", "Mach-O universal/fat 32-bit (little-endian)"),
    b"\xca\xfe\xba\xbf": (">I", "Mach-O universal/fat 64-bit (big-endian)"),
    b"\xbf\xba\xfe\xca": ("<I", "Mach-O universal/fat 64-bit (little-endian)"),
}


def detect_executable_signature(header: bytes) -> str | None:
    """Return a human-readable executable format if HEADER matches ELF or Mach-O."""
    if len(header) < 4:
        return None
    magic = header[:4]
    if magic == ELF_MAGIC:
        return "ELF executable"
    if magic in MACHO_MAGICS:
        return MACHO_MAGICS[magic]
    if magic in MACHO_FAT_MAGICS:
        endian_fmt, label = MACHO_FAT_MAGICS[magic]
        # Distinguish Mach-O fat binaries (nfat_arch is small, typically 1..32)
        # from Java .class files (which also start with 0xCAFEBABE, major >= 45).
        if len(header) >= 8:
            (nfat_arch,) = struct.unpack(endian_fmt, header[4:8])
            if 1 <= nfat_arch <= 32:
                return label
    return None


def list_tracked_files(repo: Path) -> list[str]:
    result = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z"],
        check=True,
        capture_output=True,
    )
    return [
        entry.decode("utf-8", errors="surrogateescape")
        for entry in result.stdout.split(b"\0")
        if entry
    ]


def check_repo(repo: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> list[str]:
    violations: list[str] = []
    for rel_path in list_tracked_files(repo):
        name = Path(rel_path).name
        if fnmatch(name, "test_token_*.txt"):
            violations.append(
                f"{rel_path}: forbidden tracked test JWT file (matches test_token_*.txt)"
            )

        full_path = repo / rel_path
        if full_path.is_symlink() or not full_path.is_file():
            continue

        size = full_path.stat().st_size
        if size > max_bytes:
            violations.append(
                f"{rel_path}: file size {size} bytes exceeds limit of {max_bytes} bytes"
            )

        with full_path.open("rb") as handle:
            header = handle.read(8)
        sig = detect_executable_signature(header)
        if sig is not None:
            violations.append(f"{rel_path}: forbidden tracked binary ({sig})")

    return violations


def main(argv: list[str] | None = None) -> int:
    default_repo = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo",
        type=Path,
        default=default_repo,
        help="Path to the Git repository root (default: auto-detected).",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=DEFAULT_MAX_BYTES,
        help=f"Maximum allowed tracked file size in bytes (default: {DEFAULT_MAX_BYTES}).",
    )
    args = parser.parse_args(argv)

    violations = check_repo(args.repo, max_bytes=args.max_bytes)
    if violations:
        print("Repository hygiene check failed:", file=sys.stderr)
        for violation in violations:
            print(f"  - {violation}", file=sys.stderr)
        return 1

    print(f"Repository hygiene checks passed for {args.repo}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
