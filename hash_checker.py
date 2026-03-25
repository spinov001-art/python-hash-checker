#!/usr/bin/env python3
"""
Python Hash Checker — File integrity and hash utility.

Features:
- Calculate MD5, SHA1, SHA256, SHA512 hashes
- Verify file against known hash
- Compare two files
- Batch hash entire directories
- Generate checksums file (like sha256sum)
- Verify checksums file
- Detect duplicate files
- JSON output

Usage:
    python hash_checker.py file.txt
    python hash_checker.py file.txt --algo sha512
    python hash_checker.py --verify file.txt --hash abc123...
    python hash_checker.py --compare file1.txt file2.txt
    python hash_checker.py --directory /path/to/dir
    python hash_checker.py --generate /path/to/dir > checksums.txt
    python hash_checker.py --check checksums.txt
    python hash_checker.py --duplicates /path/to/dir
"""

import os
import sys
import hashlib
import argparse
import json
from pathlib import Path
from collections import defaultdict


ALGORITHMS = ["md5", "sha1", "sha256", "sha512"]


def hash_file(filepath: str, algo: str = "sha256", chunk_size: int = 8192) -> str:
    """Calculate hash of a file."""
    h = hashlib.new(algo)
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""):
            h.update(chunk)
    return h.hexdigest()


def hash_string(text: str, algo: str = "sha256") -> str:
    """Calculate hash of a string."""
    return hashlib.new(algo, text.encode()).hexdigest()


def hash_all(filepath: str) -> dict:
    """Calculate all supported hashes for a file."""
    results = {}
    for algo in ALGORITHMS:
        results[algo] = hash_file(filepath, algo)
    return results


def verify_hash(filepath: str, expected: str, algo: str = None) -> tuple[bool, str, str]:
    """Verify file hash. Auto-detect algorithm from hash length if not specified."""
    if not algo:
        length_map = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
        algo = length_map.get(len(expected))
        if not algo:
            return False, "", f"Cannot detect algo from hash length {len(expected)}"

    actual = hash_file(filepath, algo)
    return actual.lower() == expected.lower(), actual, algo


def compare_files(file1: str, file2: str, algo: str = "sha256") -> dict:
    """Compare two files by hash."""
    h1 = hash_file(file1, algo)
    h2 = hash_file(file2, algo)
    return {
        "file1": {"path": file1, "hash": h1, "size": os.path.getsize(file1)},
        "file2": {"path": file2, "hash": h2, "size": os.path.getsize(file2)},
        "match": h1 == h2,
        "algorithm": algo,
    }


def hash_directory(dirpath: str, algo: str = "sha256", exclude: list = None) -> list:
    """Hash all files in a directory."""
    exclude = exclude or ["__pycache__", ".git", "node_modules", ".DS_Store"]
    results = []
    for root, dirs, files in os.walk(dirpath):
        dirs[:] = [d for d in dirs if d not in exclude]
        for fname in sorted(files):
            if fname in exclude or fname.startswith("."):
                continue
            full = os.path.join(root, fname)
            rel = os.path.relpath(full, dirpath)
            try:
                h = hash_file(full, algo)
                size = os.path.getsize(full)
                results.append({"file": rel, "hash": h, "size": size})
            except (PermissionError, OSError) as e:
                results.append({"file": rel, "error": str(e)})
    return results


def generate_checksums(dirpath: str, algo: str = "sha256") -> str:
    """Generate checksums file (compatible with sha256sum format)."""
    lines = []
    entries = hash_directory(dirpath, algo)
    for entry in entries:
        if "hash" in entry:
            lines.append(f"{entry['hash']}  {entry['file']}")
    return "\n".join(lines)


def verify_checksums(checksums_file: str, basedir: str = None, algo: str = None) -> list:
    """Verify checksums from a checksums file."""
    if not basedir:
        basedir = os.path.dirname(os.path.abspath(checksums_file))

    results = []
    with open(checksums_file) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("  ", 1)
            if len(parts) != 2:
                continue
            expected_hash, filepath = parts
            full_path = os.path.join(basedir, filepath)

            if not os.path.exists(full_path):
                results.append({"file": filepath, "status": "MISSING"})
                continue

            match, actual, detected_algo = verify_hash(full_path, expected_hash, algo)
            results.append({
                "file": filepath,
                "status": "OK" if match else "FAILED",
                "expected": expected_hash,
                "actual": actual,
                "algorithm": detected_algo,
            })
    return results


def find_duplicates(dirpath: str, algo: str = "sha256") -> dict:
    """Find duplicate files by hash."""
    hash_map = defaultdict(list)
    entries = hash_directory(dirpath, algo)
    for entry in entries:
        if "hash" in entry:
            hash_map[entry["hash"]].append(entry)

    duplicates = {h: files for h, files in hash_map.items() if len(files) > 1}
    total_wasted = sum(
        sum(f["size"] for f in files[1:])
        for files in duplicates.values()
    )
    return {"groups": len(duplicates), "wasted_bytes": total_wasted, "duplicates": duplicates}


def format_size(size: int) -> str:
    """Format bytes to human-readable."""
    for unit in ["B", "KB", "MB", "GB"]:
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def main():
    parser = argparse.ArgumentParser(description="Python Hash Checker — file integrity tool")
    parser.add_argument("file", nargs="?", help="File to hash")
    parser.add_argument("--algo", "-a", default="sha256", choices=ALGORITHMS, help="Hash algorithm")
    parser.add_argument("--all", action="store_true", help="Show all hash algorithms")
    parser.add_argument("--verify", "-v", help="File to verify")
    parser.add_argument("--hash", help="Expected hash for verification")
    parser.add_argument("--compare", "-c", nargs=2, metavar="FILE", help="Compare two files")
    parser.add_argument("--directory", "-d", help="Hash all files in directory")
    parser.add_argument("--generate", "-g", help="Generate checksums for directory")
    parser.add_argument("--check", help="Verify checksums file")
    parser.add_argument("--duplicates", help="Find duplicate files in directory")
    parser.add_argument("--string", "-s", help="Hash a string instead of file")
    parser.add_argument("--json", "-j", action="store_true", help="JSON output")

    args = parser.parse_args()

    if args.string:
        if args.all:
            results = {algo: hash_string(args.string, algo) for algo in ALGORITHMS}
        else:
            results = {args.algo: hash_string(args.string, args.algo)}
        if args.json:
            print(json.dumps(results, indent=2))
        else:
            for algo, h in results.items():
                print(f"{algo:<8} {h}")

    elif args.verify and args.hash:
        match, actual, algo = verify_hash(args.verify, args.hash, args.algo if args.algo != "sha256" else None)
        if args.json:
            print(json.dumps({"file": args.verify, "match": match, "actual": actual, "algo": algo}))
        else:
            status = "MATCH ✓" if match else "MISMATCH ✗"
            print(f"{status} ({algo})")
            if not match:
                print(f"  Expected: {args.hash}")
                print(f"  Actual:   {actual}")

    elif args.compare:
        result = compare_files(args.compare[0], args.compare[1], args.algo)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            status = "IDENTICAL" if result["match"] else "DIFFERENT"
            print(f"{status} ({args.algo})")
            print(f"  {args.compare[0]}: {result['file1']['hash']}")
            print(f"  {args.compare[1]}: {result['file2']['hash']}")

    elif args.directory:
        entries = hash_directory(args.directory, args.algo)
        if args.json:
            print(json.dumps(entries, indent=2))
        else:
            for e in entries:
                if "error" in e:
                    print(f"ERROR  {e['file']}: {e['error']}")
                else:
                    print(f"{e['hash']}  {e['file']}  ({format_size(e['size'])})")
            print(f"\nTotal: {len(entries)} files")

    elif args.generate:
        print(generate_checksums(args.generate, args.algo))

    elif args.check:
        results = verify_checksums(args.check, algo=args.algo if args.algo != "sha256" else None)
        if args.json:
            print(json.dumps(results, indent=2))
        else:
            ok = sum(1 for r in results if r["status"] == "OK")
            fail = sum(1 for r in results if r["status"] == "FAILED")
            miss = sum(1 for r in results if r["status"] == "MISSING")
            for r in results:
                print(f"{r['status']:<8} {r['file']}")
            print(f"\n{ok} OK, {fail} FAILED, {miss} MISSING")

    elif args.duplicates:
        result = find_duplicates(args.duplicates, args.algo)
        if args.json:
            print(json.dumps(result, indent=2, default=str))
        else:
            if not result["duplicates"]:
                print("No duplicates found.")
            else:
                for h, files in result["duplicates"].items():
                    print(f"\nDuplicate group ({format_size(files[0]['size'])}):")
                    for f in files:
                        print(f"  {f['file']}")
                print(f"\n{result['groups']} groups, {format_size(result['wasted_bytes'])} wasted")

    elif args.file:
        if args.all:
            results = hash_all(args.file)
            if args.json:
                print(json.dumps({"file": args.file, "hashes": results}))
            else:
                size = os.path.getsize(args.file)
                print(f"File: {args.file} ({format_size(size)})\n")
                for algo, h in results.items():
                    print(f"{algo:<8} {h}")
        else:
            h = hash_file(args.file, args.algo)
            if args.json:
                print(json.dumps({"file": args.file, "algorithm": args.algo, "hash": h}))
            else:
                print(h)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
