import time
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix


def evaluate(detector, X_test, y_test):
    t = time.perf_counter()
    y_pred = detector.predict(X_test)
    dt = time.perf_counter() - t
    tn, fp, fn, tp = confusion_matrix(y_test, y_pred, labels=[0, 1]).ravel()
    return {
        "Modelo": detector.name,
        "Accuracy": accuracy_score(y_test, y_pred),
        "Precisión": precision_score(y_test, y_pred, zero_division=0),
        "Sensibilidad (recall)": recall_score(y_test, y_pred, zero_division=0),
        "F1": f1_score(y_test, y_pred, zero_division=0),
        "Falsos positivos": int(fp),
        "Falsos negativos": int(fn),
        "µs/ventana": dt / len(X_test) * 1e6,
    }


def compare(detectors, X_test, y_test):
    return pd.DataFrame([evaluate(d, X_test, y_test) for d in detectors]).round(4)
