import os
import joblib
from sklearn.ensemble import RandomForestClassifier
from app.features import extract_url_features

# Seed training examples (expandable later with PhishTank / OpenPhish CSVs)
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
]

MALICIOUS_URLS = [
    "http://192.168.1.45/login-secure-update/verify.php",
    "http://paypal-account-security-verify.com/signin",
    "http://secure-banking-login.update-credentials-now.xyz/auth",
    "http://www.g00gle-verify-account.tk/login?user=admin",
    "http://amazon.com.account-update-verify.info/session",
    "http://login.microsoftonline.com.security-alert-9921.ru/",
    "http://apple-id-locked-verify-immediately.net/unlock",
    "http://bit.ly/3x99aBc-bank-verify-login@evil.com",
    "http://update-your-kyc-bank-account-secure.top/verify",
    "http://89.208.107.12/admin/login.html",
    "https://amazon.com.account-verify.net/signin",
    "https://paypal.com.secure-login-update.org/auth",
    "https://rnicrosoft.com/login",
    "https://rnicrosoft.com/login",
    "https://paypa1.com/signin",
    "https://paypa1.com/signin",
    "https://rnicrosoft.com",
    "https://paypa1.com/signin",
    "https://g00gle.com/login",
    "https://arnazon.com/account"
]


def train():
    urls = BENIGN_URLS + MALICIOUS_URLS
    labels = [0] * len(BENIGN_URLS) + [1] * len(MALICIOUS_URLS)  # 0 = safe, 1 = malicious

    X = [extract_url_features(u) for u in urls]
    clf = RandomForestClassifier(n_estimators=100, random_state=42)
    clf.fit(X, labels)

    os.makedirs("models", exist_ok=True)
    joblib.dump(clf, "models/url_model.joblib")
    print("Model trained and saved to models/url_model.joblib")


if __name__ == "__main__":
    train()