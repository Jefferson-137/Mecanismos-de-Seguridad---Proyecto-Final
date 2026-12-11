import pandas as pd

from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

df = pd.read_csv("data/wlan/wlan_preparado.csv")

train = df[df["conjunto"] == "train"].copy()
test = df[df["conjunto"] == "test"].copy()

# Buscar el mejor umbral usando únicamente entrenamiento
mejor_umbral = 0
mejor_f1 = -1

for umbral in sorted(train["desasociaciones"].unique()):

    pred = (
        train["desasociaciones"] > umbral
    ).astype(int)

    f1 = f1_score(
        train["label"],
        pred,
        zero_division=0
    )

    if f1 > mejor_f1:
        mejor_f1 = f1
        mejor_umbral = umbral

print("\n=== UMBRAL SELECCIONADO ===")
print("Desasociaciones por minuto:", mejor_umbral)

# Evaluar el umbral con datos de prueba
pred_test = (
    test["desasociaciones"] > mejor_umbral
).astype(int)

print("\n=== RESULTADOS DEL DETECTOR POR UMBRAL ===")

print(
    "Precisión:",
    round(
        precision_score(
            test["label"],
            pred_test,
            zero_division=0
        ), 4
    )
)

print(
    "Sensibilidad:",
    round(
        recall_score(
            test["label"],
            pred_test,
            zero_division=0
        ), 4
    )
)

print(
    "F1-score:",
    round(
        f1_score(
            test["label"],
            pred_test,
            zero_division=0
        ), 4
    )
)

print("\n=== MATRIZ DE CONFUSIÓN ===")

print(
    confusion_matrix(
        test["label"],
        pred_test,
        labels=[0, 1]
    )
)