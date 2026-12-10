#!/bin/bash
# run_protocol.sh -- self-test of the Python protocol model protocol_v2.py
# (RFC 8452 vectors, GCM, tags, replay rules, IV uniqueness). No RTL.
cd "$(dirname "$0")"
PYTHONPATH=. python3 test_protocol_v2.py
