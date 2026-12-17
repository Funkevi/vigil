import os
import requests


def fetch(url):
    """Plain runtime network usage: should not be flagged as malicious."""
    return requests.get(url, timeout=10, headers={"Authorization": os.environ.get("SERVICE_TOKEN", "")}).json()


if __name__ == "__main__":
    print(fetch("https://example.org/data.json"))
