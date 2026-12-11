from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)


# Rutas
DATASET = Path("data/wan/train/wan_preparado.csv")
CARPETA_MODELOS = Path("models")

CARPETA_MODELOS.mkdir(exist_ok=True)

print("=" * 65)
print("ENTRENAMIENTO DEL DETECTOR WAN - SYN FLOOD")
print("=" * 65)


# 1. Cargar datos
print("\n1. Cargando conjunto de entrenamiento...")

df = pd.read_csv(DATASET)

print(f"Registros disponibles: {len(df):,}")


# 2. Separar características y etiquetas

COLUMNAS_EXCLUIDAS_V2 = [
    "Flow Bytes/s",
    "Packet Length Mean"
]

X = df.drop(
    columns=["Label"] + COLUMNAS_EXCLUIDAS_V2,
    errors="ignore"
)

y = df["Label"].astype(int)

print("\nCaracterísticas excluidas en V2:")

for columna in COLUMNAS_EXCLUIDAS_V2:
    print(f"- {columna}")

# Asegurar que las características sean numéricas
X = X.apply(pd.to_numeric, errors="coerce")

# Reemplazar valores infinitos
X = X.replace([np.inf, -np.inf], np.nan)

# Eliminar columnas completamente vacías
X = X.dropna(axis=1, how="all")

print(f"Características utilizadas: {X.shape[1]}")


# 3. Dividir entrenamiento y validación
X_train, X_valid, y_train, y_valid = train_test_split(
    X,
    y,
    test_size=0.25,
    random_state=42,
    stratify=y
)

print("\n2. División de datos:")
print(f"Entrenamiento: {len(X_train):,} registros")
print(f"Validación: {len(X_valid):,} registros")


# 4. Definir modelos
modelos = {
    "Random Forest": make_pipeline(
        SimpleImputer(strategy="median"),
        RandomForestClassifier(
            n_estimators=200,
            min_samples_leaf=3,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1
        )
    ),

    "Regresión logística": make_pipeline(
        SimpleImputer(strategy="median"),
        StandardScaler(),
        LogisticRegression(
            class_weight="balanced",
            max_iter=2000,
            random_state=42
        )
    )
}


# 5. Entrenar y evaluar
resultados = []

for nombre, modelo in modelos.items():

    print("\n" + "=" * 65)
    print(f"MODELO: {nombre}")
    print("=" * 65)

    print("Entrenando...")

    modelo.fit(X_train, y_train)

    print("Entrenamiento terminado.")

    predicciones = modelo.predict(X_valid)

    accuracy = accuracy_score(y_valid, predicciones)
    precision = precision_score(
        y_valid, predicciones, zero_division=0
    )
    recall = recall_score(
        y_valid, predicciones, zero_division=0
    )
    f1 = f1_score(
        y_valid, predicciones, zero_division=0
    )

    matriz = confusion_matrix(
        y_valid,
        predicciones,
        labels=[0, 1]
    )

    print("\nRESULTADOS:")
    print(f"Exactitud: {accuracy:.4f}")
    print(f"Precisión: {precision:.4f}")
    print(f"Sensibilidad: {recall:.4f}")
    print(f"F1-score: {f1:.4f}")

    print("\nMATRIZ DE CONFUSIÓN:")
    print(matriz)

    print("\nREPORTE DE CLASIFICACIÓN:")
    print(
        classification_report(
            y_valid,
            predicciones,
            target_names=["Normal", "SYN flood"],
            zero_division=0
        )
    )

    resultados.append({
        "Modelo": nombre,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1": f1
    })

    # Guardar Random Forest
    if nombre == "Random Forest":

        ruta_modelo = CARPETA_MODELOS / "wan_random_forest_v2.joblib"
        joblib.dump(
            {
                "modelo": modelo,
                "columnas": X.columns.tolist(),
                "tipo": "WAN - SYN flood",
                "origen": "CIC-DDoS2019 - entrenamiento experimental"
            },
            ruta_modelo
        )

        print(f"\nModelo guardado en: {ruta_modelo}")


# 6. Comparación final
print("\n" + "=" * 65)
print("COMPARACIÓN DE MODELOS")
print("=" * 65)

tabla = pd.DataFrame(resultados)

print(tabla.to_string(index=False))

print("\nENTRENAMIENTO FINALIZADO CORRECTAMENTE")