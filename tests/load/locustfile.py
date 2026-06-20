"""Load test with Locust — run with: locust -f tests/load/locustfile.py --host http://localhost:8000"""

import random
from locust import HttpUser, task, between

SAFE_URLS = [
    "https://www.google.com",
    "https://github.com",
    "https://www.wikipedia.org",
    "https://stackoverflow.com",
]

PHISH_URLS = [
    "http://paypa1-login-secure.xyz",
    "http://microsofft-login.com/verify",
    "http://secure-apple-id-verify.net/login",
]


class ScanUser(HttpUser):
    wait_time = between(1, 3)

    @task(4)
    def scan_fast(self):
        url = random.choice(SAFE_URLS + PHISH_URLS)
        self.client.post(
            "/api/v1/scan",
            json={"url": url, "mode": "fast"},
            name="/api/v1/scan [fast]",
        )

    @task(1)
    def scan_full(self):
        url = random.choice(SAFE_URLS + PHISH_URLS)
        self.client.post(
            "/api/v1/scan",
            json={"url": url, "mode": "full"},
            name="/api/v1/scan [full]",
        )

    @task(2)
    def get_history(self):
        self.client.get("/api/v1/history?page=1&page_size=10")

    @task(1)
    def health_check(self):
        self.client.get("/api/v1/health")
