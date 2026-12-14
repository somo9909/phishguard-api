import csv
import os
from pathlib import Path
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from app.features import extract_url_features

BENIGN_URLS = [
    "https://github.com/torvalds/linux",
    "https://docs.python.org/3/library/urllib.parse.html",
    "https://www.wikipedia.org/wiki/Machine_learning",
    "https://fastapi.tiangolo.com/tutorial/",
    "https://stackoverflow.com/questions/tagged/python",
    "https://www.google.com/search?q=cybersecurity",
    "https://news.ycombinator.com/",
    "https://scikit-learn.org/stable/modules/ensemble.html",
    "https://www.microsoft.com/en-us/security",
    "https://developer.mozilla.org/en-US/docs/Web/HTTP",
    "https://www.amazon.in/gp/help/customer/display.html",
    "https://www.apple.com/in/macbook-air/",
    "https://www.netflix.com/in/browse",
    "https://www.paypal.com/in/webapps/mpp/home",
    "https://sbi.co.in/web/personal-banking",
    "https://www.hdfcbank.com/personal/ways-to-bank",
]

MALICIOUS_URLS = [
    "http://192.168.1.45/login-secure-update/verify.php",
    "http://89.208.107.12/admin/login.html",
    "http://paypal-account-security-verify.com/signin",
    "http://secure-banking-login.update-credentials-now.xyz/auth",
    "http://www.g00gle-verify-account.tk/login?user=admin",
    "https://amazon.com.account-verify.net/signin",
    "https://paypal.com.secure-login-update.org/auth",
    "http://login.microsoftonline.com.security-alert-9921.ru/",
    "http://apple-id-locked-verify-immediately.info/unlock",
    "http://bit.ly/3x99aBc-bank-verify-login@evil.com",
    "http://update-your-kyc-bank-account-secure.top/verify",
    "https://rnicrosoft.com",
    "https://rnicrosoft.com/login",
    "https://paypa1.com/signin",
    "https://g00gle.com/login",
    "https://arnazon.com/account",
]


def load_dataset() -> tuple[list[str], list[int]]:
    for candidate in (Path("data/urls.csv"), Path("data/train_urls.csv")):
        if candidate.exists():
            urls, labels = [], []
            with candidate.open("r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    urls.append(row["url"].strip())
                    labels.append(int(row["label"]))
            print(f"Loaded {len(urls)} URLs from {candidate}")
            return urls, labels

    print("Using built-in seed dataset (add data/urls.csv to scale to 50k+ URLs)")
    urls = BENIGN_URLS + MALICIOUS_URLS
    labels = [0] * len(BENIGN_URLS) + [1] * len(MALICIOUS_URLS)
    return urls, labels


def train():
    urls, labels = load_dataset()
    X = [extract_url_features(u) for u in urls]

    X_train, X_test, y_train, y_test = train_test_split(
        X, labels, test_size=0.25, random_state=42, stratify=labels
    )

    clf = RandomForestClassifier(n_estimators=150, random_state=42, n_jobs=-1)
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    print("\n--- Validation Report ---")
    print(classification_report(y_test, y_pred, target_names=["SAFE", "MALICIOUS"]))

    # Refit on 100% of available data before saving production artifact
    clf.fit(X, labels)
    os.makedirs("models", exist_ok=True)
    joblib.dump(clf, "models/url_model.joblib")
    print("Model trained and saved to models/url_model.joblib")


if __name__ == "__main__":
    train()