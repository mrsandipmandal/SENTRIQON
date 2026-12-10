"""Scanning engine: adapters, egress, normalisation, worker and reports.

Nothing in this package may be called from an HTTP request handler. The API
creates a queued scan; a worker (scripts/run_worker.py) executes it.
"""
