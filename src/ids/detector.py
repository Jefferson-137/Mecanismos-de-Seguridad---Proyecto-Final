import time
from abc import ABC, abstractmethod
from dataclasses import dataclass

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline


@dataclass
class Alert:
    type: str
    timestamp: float
    source: str
    score: float


class Detector(ABC):
    name = "base"

    @abstractmethod
    def train(self, X, y): ...

    @abstractmethod
    def predict(self, X): ...

    def predict_proba(self, X):
        return self.predict(X).astype(float)

    def save(self, path): joblib.dump(self, path)

    @staticmethod
    def load(path): return joblib.load(path)


class RandomForestDetector(Detector):
    name = "Random Forest"

    def __init__(self):
        self.model = make_pipeline(
            StandardScaler(),
            RandomForestClassifier(n_estimators=150, class_weight="balanced", random_state=42, n_jobs=-1))

    def train(self, X, y): self.model.fit(X, y); return self
    def predict(self, X): return self.model.predict(X)
    def predict_proba(self, X): return self.model.predict_proba(X)[:, 1]


class LogisticDetector(Detector):
    """Línea base lineal: es la ecuación y = f(Wx + b) de tu sección III-D."""
    name = "Regresión logística"

    def __init__(self):
        self.model = make_pipeline(StandardScaler(), LogisticRegression(class_weight="balanced", max_iter=1000))

    def train(self, X, y): self.model.fit(X, y); return self
    def predict(self, X): return self.model.predict(X)
    def predict_proba(self, X): return self.model.predict_proba(X)[:, 1]


class ThresholdDetector(Detector):
    """Imita un IDS por firmas/umbral estático (tipo regla de Snort): un solo umbral fijo."""
    name = "Umbral estático (tipo firma)"

    def __init__(self, feature, threshold):
        self.feature, self.threshold = feature, threshold

    def train(self, X, y): return self
    def predict(self, X): return (X[self.feature].values > self.threshold).astype(int)
