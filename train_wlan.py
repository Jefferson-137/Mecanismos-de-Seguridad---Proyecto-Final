import pandas as pd
import joblib

from pathlib import Path
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

# Cargar dataset preparado
df = pd.read_csv("data/wlan/wlan_preparado.csv")

# Características para identificar patrones sospechosos
features = [
    "eventos",
    "asociaciones",
    "desasociaciones",
    "proporcion_desasociaciones",
    "diferencia_eventos"
]

# Separar entrenamiento y prueba
train = df[df["conjunto"] == "train"]
test = df[df["conjunto"] == "test"]

X_train = train[features]
y_train = train["label"]

X_test = test[features]
y_test = test["label"]

# Crear modelo Random Forest
modelo = RandomForestClassifier(
    n_estimators=200,
    max_depth=12,
    min_samples_leaf=5,
    class_weight="balanced",
    random_state=42,
    n_jobs=-1
)

print("\n=== ENTRENANDO MODELO WLAN ===")

modelo.fit(X_train, y_train)

print("Entrenamiento finalizado.")

# Realizar predicciones
y_pred = modelo.predict(X_test)

# Evaluar modelo
print("\n=== RESULTADOS WLAN ===")

print(
    "Exactitud:",
    round(accuracy_score(y_test, y_pred), 4)
)

print(
    "Precisión:",
    round(precision_score(y_test, y_pred, zero_division=0), 4)
)

print(
    "Sensibilidad:",
    round(recall_score(y_test, y_pred, zero_division=0), 4)
)

print(
    "F1-score:",
    round(f1_score(y_test, y_pred, zero_division=0), 4)
)

print("\n=== MATRIZ DE CONFUSIÓN ===")

print(
    confusion_matrix(
        y_test,
        y_pred,
        labels=[0, 1]
    )
)

print("\n=== REPORTE DE CLASIFICACIÓN ===")

print(
    classification_report(
        y_test,
        y_pred,
        labels=[0, 1],
        target_names=["Normal", "Ataque"],
        zero_division=0
    )
)

print("\n=== IMPORTANCIA DE CARACTERÍSTICAS ===")

importancias = pd.Series(
    modelo.feature_importances_,
    index=features
).sort_values(ascending=False)

print(importancias)

# Guardar modelo
Path("models").mkdir(exist_ok=True)

joblib.dump(
    {
        "modelo": modelo,
        "features": features
    },
    "models/wlan_random_forest.joblib"
)

print("\nModelo guardado correctamente.")