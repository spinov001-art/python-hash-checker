# Python Hash Checker

Zero-dependency file integrity and hash utility. Verify downloads, find duplicates, generate checksums.

> **The Story:** A developer downloaded a Linux ISO, skipped hash verification, and installed a compromised image. Two weeks later, their server was mining crypto for someone else. Always verify your hashes.

## Features

- **Multiple algorithms** — MD5, SHA1, SHA256, SHA512
- **File verification** — check file against known hash (auto-detects algorithm)
- **File comparison** — are two files identical?
- **Directory hashing** — hash every file in a directory tree
- **Checksums file** — generate/verify `sha256sum`-compatible checksums
- **Duplicate finder** — find identical files wasting disk space
- **String hashing** — hash text directly from command line
- **JSON output** — pipe into other tools
- **Zero dependencies** — pure Python 3

## Quick Start

```bash
# Hash a file (SHA256 by default)
python hash_checker.py document.pdf

# All algorithms at once
python hash_checker.py document.pdf --all

# Verify download against known hash
python hash_checker.py --verify ubuntu.iso --hash e3b0c44298fc1c149afbf4c8996fb924...

# Compare two files
python hash_checker.py --compare original.zip download.zip

# Hash all files in a directory
python hash_checker.py --directory /path/to/project

# Generate checksums file
python hash_checker.py --generate /path/to/release > checksums.sha256

# Verify checksums
python hash_checker.py --check checksums.sha256

# Find duplicate files
python hash_checker.py --duplicates ~/Documents

# Hash a string
python hash_checker.py --string "hello world"
```

## Use Cases

- **Download verification** — verify ISOs, packages, binaries against published hashes
- **Deployment integrity** — ensure production files match build artifacts
- **Disk cleanup** — find and remove duplicate files
- **Forensics** — document file integrity chain of custody
- **CI/CD** — generate checksums for release artifacts
- **Backup verification** — confirm backup matches original

## More Python Tools

- [python-backup-tool](https://github.com/spinov001-art/python-backup-tool) — incremental backup utility
- [python-file-organizer](https://github.com/spinov001-art/python-file-organizer) — auto-sort files by type
- [python-port-scanner](https://github.com/spinov001-art/python-port-scanner) — TCP port scanner
- [awesome-python-automation-2026](https://github.com/spinov001-art/awesome-python-automation-2026) — curated Python tools list

## License

MIT


---

## Need a Custom Tool Built?

I build **production-ready scrapers, APIs, and data tools** — 78+ deployed on Apify, 270+ open-source repos.

📧 **[spinov001@gmail.com](mailto:spinov001@gmail.com)** — **$250 flat rate, 48h delivery.** Describe your project, get a free estimate in 2 hours.

🔧 **[Browse 78+ ready-made tools on Apify →](https://apify.com/knotless_cadence)**

