# N3XA Core Security Engine

This directory contains the source code for the N3XA Core (Rust) and Machine Learning (Python) platform.

For the project overview, quickstart, and full documentation, please refer to the root [README.md](../README.md).

## Quick Build & Test

```bash
# Build Rust Core
cargo build

# Run Rust unit tests
cargo test --lib

# Run Python regression tests
py -m unittest discover -s tests -p "test_*.py"

# Run full empirical validation suite
py tests/test_detection_suite.py
```
