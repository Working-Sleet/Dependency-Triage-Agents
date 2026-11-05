"""Deliberately outdated sample script for the triage agent's demo."""
import requests


def fetch_status(url: str) -> int:
    return requests.get(url, timeout=5).status_code


if __name__ == "__main__":
    print(fetch_status("https://example.com"))
