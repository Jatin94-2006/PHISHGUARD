import math
import re
from urllib.parse import urlparse

# Try importing scikit-learn for advanced ML Ensemble modeling
SKLEARN_AVAILABLE = False
try:
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.naive_bayes import MultinomialNB
    from sklearn.ensemble import RandomForestClassifier, VotingClassifier
    from sklearn.linear_model import LogisticRegression
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False

class PhishGuardMLModel:
    def __init__(self):
        self.sklearn_ready = False
        self.training_corpus = [
            ("https://www.google.com", 0),
            ("https://github.com/login", 0),
            ("https://bankofamerica.com", 0),
            ("https://amazon.com/orders", 0),
            ("https://wikipedia.org", 0),
            ("http://paypal-security-update-verify-account.com", 1),
            ("http://192.168.1.1/login.php?user=admin", 1),
            ("http://bankofamerica-login-portal.net/signin", 1),
            ("https://paypal-security-update.com", 1),
            ("http://secure-identity-bank-auth.net/login", 1),
            ("Dear user, your account has been suspended. Please click here to verify password.", 1),
            ("Urgent notice: unauthorized login attempt on your bank account. Immediate action required.", 1),
            ("Hi John, here is the report for our weekly team meeting.", 0),
            ("Your invoice for July 2026 is attached.", 0)
        ]
        self._fit_ensemble()

    def _fit_ensemble(self):
        """Fit or retrain multi-estimator Voting Ensemble model."""
        if not SKLEARN_AVAILABLE:
            self.sklearn_ready = False
            return

        try:
            texts = [item[0] for item in self.training_corpus]
            labels = [item[1] for item in self.training_corpus]

            self.vectorizer = TfidfVectorizer(ngram_range=(1, 2), analyzer='char_wb', max_features=1000)
            X = self.vectorizer.fit_transform(texts)

            clf1 = MultinomialNB()
            clf2 = RandomForestClassifier(n_estimators=25, random_state=42)
            clf3 = LogisticRegression(max_iter=200, random_state=42)

            self.ensemble_clf = VotingClassifier(
                estimators=[('nb', clf1), ('rf', clf2), ('lr', clf3)],
                voting='soft'
            )
            self.ensemble_clf.fit(X, labels)
            self.sklearn_ready = True
        except Exception as e:
            print(f"ML Ensemble Init Warning: {e}")
            self.sklearn_ready = False

    def train_on_feedback(self, target_text, correct_label):
        """Dynamically add new feedback sample (0=Safe, 1=Phishing) and retrain ensemble model."""
        if not target_text:
            return False

        label_int = 1 if (correct_label in [1, '1', 'phishing', 'dangerous', 'Dangerous']) else 0
        self.training_corpus.append((target_text, label_int))
        self._fit_ensemble()
        return True

    def calculate_entropy(self, text):
        """Calculates Shannon entropy of string (higher entropy = random/obfuscated names)."""
        if not text:
            return 0.0
        prob = [float(text.count(c)) / len(text) for c in set(text)]
        return -sum([p * math.log(p, 2) for p in prob])

    def predict_url_ml(self, url_str):
        """Predict risk score for URL using Ensemble ML & Feature Analytics."""
        features = []
        ml_score = 0.0

        if not url_str:
            return {"score": 0.0, "confidence": 100.0, "verdict": "Safe", "signals": []}

        # 1. Lexical Entropy
        entropy = self.calculate_entropy(url_str)
        if entropy > 4.2:
            ml_score += 25
            features.append(f"High Lexical Entropy ({entropy:.2f} bits) indicates domain obfuscation")

        # 2. Subdomain & Path Depth
        parsed = urlparse(url_str if url_str.startswith(('http://', 'https://')) else f'http://{url_str}')
        subdomains = parsed.netloc.split('.')
        if len(subdomains) > 3:
            ml_score += 20
            features.append(f"Excessive Subdomain Level ({len(subdomains)} levels)")

        # 3. Special Character Ratio
        spec_chars = re.findall(r'[@%\-\?=\_\.]', url_str)
        spec_ratio = len(spec_chars) / max(len(url_str), 1)
        if spec_ratio > 0.15:
            ml_score += 20
            features.append(f"High Symbol Density ({spec_ratio*100:.1f}% special chars)")

        # 4. Ensemble ML inference if ready
        if self.sklearn_ready:
            try:
                X_val = self.vectorizer.transform([url_str])
                prob = self.ensemble_clf.predict_proba(X_val)[0][1] # Probability of phishing
                sklearn_score = prob * 100
                ml_score = (ml_score * 0.3) + (sklearn_score * 0.7)
                features.append(f"Ensemble Voting Classifier Probability: {sklearn_score:.1f}% Phishing Match (RandomForest + NaiveBayes + LogisticReg)")
            except Exception:
                pass

        final_ml_score = min(max(ml_score, 0.0), 100.0)
        confidence = min(78.0 + (abs(final_ml_score - 50.0) * 0.4), 99.5)

        verdict = "Safe"
        if final_ml_score > 65:
            verdict = "High Risk Phishing"
        elif final_ml_score > 30:
            verdict = "Suspicious Pattern"

        return {
            "score": round(final_ml_score, 1),
            "confidence": round(confidence, 1),
            "verdict": verdict,
            "signals": features
        }

    def predict_email_ml(self, email_text):
        """Predict risk score for Email text using Ensemble ML & Feature Analytics."""
        features = []
        ml_score = 0.0

        if not email_text:
            return {"score": 0.0, "confidence": 100.0, "verdict": "Safe", "signals": []}

        text_lower = email_text.lower()

        # Urgency & Coercion Term Density
        phishing_ngrams = ["urgent", "account suspended", "verify credentials", "immediate action required", "login attempt", "security alert", "password reset"]
        matches = [phrase for phrase in phishing_ngrams if phrase in text_lower]
        if matches:
            ml_score += min(18.0 * len(matches), 50.0)
            features.append(f"Urgency N-Gram Cluster Detected: {matches}")

        # Exclamation & Imperative Command Density
        excl_count = email_text.count('!')
        if excl_count >= 3:
            ml_score += 15
            features.append(f"Punctuation Coercion: {excl_count} exclamation marks")

        # Link Density
        links = re.findall(r'https?://', text_lower)
        if len(links) >= 2:
            ml_score += 20
            features.append(f"High Call-To-Action Link Frequency ({len(links)} URLs embedded)")

        # Ensemble ML inference if ready
        if self.sklearn_ready:
            try:
                X_val = self.vectorizer.transform([email_text])
                prob = self.ensemble_clf.predict_proba(X_val)[0][1]
                sklearn_score = prob * 100
                ml_score = (ml_score * 0.3) + (sklearn_score * 0.7)
                features.append(f"TF-IDF Ensemble Phishing Probability: {sklearn_score:.1f}% Match")
            except Exception:
                pass

        final_ml_score = min(max(ml_score, 0.0), 100.0)
        confidence = min(80.0 + (abs(final_ml_score - 50.0) * 0.35), 98.8)

        verdict = "Safe"
        if final_ml_score > 60:
            verdict = "High Risk Phishing"
        elif final_ml_score > 25:
            verdict = "Suspicious Pattern"

        return {
            "score": round(final_ml_score, 1),
            "confidence": round(confidence, 1),
            "verdict": verdict,
            "signals": features
        }

# Global singleton model instance
ml_model = PhishGuardMLModel()

