import csv
import io
import os
import random
import urllib.request
import zipfile

LOCAL_PHISHTANK_CSV = "verified_online.csv"
TRANCO_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"
TARGET_PER_CLASS = 10000  # 10,000 malicious + 10,000 benign = 20,000 total URLs

BENIGN_PATHS = [
    "",
    "",
    "",
    "/about",
    "/docs/getting-started",
    "/blog/engineering-update",
    "/products/overview",
    "/help/articles/204819",
    "/en-us/security",
    "/drive/my-drive",
]


def load_local_phishing_urls(path: str, limit: int) -> list[str]:
    print(f"Reading phishing URLs from {path}...")
    urls = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        reader = csv.DictReader(f)
        for row in reader:
            u = row.get("url", "").strip()
            if u:
                urls.append(u)
            if len(urls) >= limit:
                break
    print(f"Loaded {len(urls)} phishing URLs.")
    return urls


def fetch_benign_urls(limit: int) -> list[str]:
    print("Downloading top legitimate domains from Tranco...")
    req = urllib.request.Request(
        TRANCO_ZIP_URL,
        headers={"User-Agent": "phishguard-research-ml/1.0"},
    )
    urls = []
    with urllib.request.urlopen(req, timeout=30) as resp:
        zip_bytes = io.BytesIO(resp.read())

    rng = random.Random(42)
    with zipfile.ZipFile(zip_bytes) as zf:
        csv_name = zf.namelist()[0]
        with zf.open(csv_name) as f:
            text = io.TextIOWrapper(f, encoding="utf-8", errors="ignore")
            reader = csv.reader(text)
            for row in reader:
                if len(row) >= 2:
                    domain = row[1].strip()
                    path = rng.choice(BENIGN_PATHS)
                    urls.append(f"https://{domain}{path}")
                if len(urls) >= limit:
                    break
    print(f"Collected {len(urls)} benign URLs.")
    return urls


def main():
    phishing = load_local_phishing_urls(LOCAL_PHISHTANK_CSV, TARGET_PER_CLASS)
    benign = fetch_benign_urls(len(phishing))

    rows = [(u, 1) for u in phishing] + [(u, 0) for u in benign]
    random.seed(42)
    random.shuffle(rows)

    os.makedirs("data", exist_ok=True)
    out_path = "data/urls.csv"
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label"])
        writer.writerows(rows)

    print(f"Saved {len(rows)} balanced URLs to {out_path}")


if __name__ == "__main__":
    main()