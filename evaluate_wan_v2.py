from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)


RUTA_MODELO = Path("models/wan_random_forest_v2.joblib")
RUTA_DATOS = Path("data/wan/test/Syn.csv")

print("=" * 65)
print("EVALUACIÓN INDEPENDIENTE - RANDOM FOREST WAN")
print("=" * 65)

# Cargar el modelo entrenado
paquete = joblib.load(RUTA_MODELO)

modelo = paquete["modelo"]
caracteristicas = paquete["columnas"]

print(f"\nCaracterísticas del modelo: {len(caracteristicas)}")

# Seleccionar columnas necesarias
columnas_necesarias = set(caracteristicas + ["Label"])

muestras = []
generador = np.random.default_rng(42)

total_normal = 0
total_syn = 0

print("\nLeyendo archivo de evaluación...")
print("Este proceso puede tardar varios minutos.")

for bloque in pd.read_csv(
    RUTA_DATOS,
    usecols=lambda c: c.strip() in columnas_necesarias,
    chunksize=50000,
    low_memory=False
):

    bloque.columns = bloque.columns.str.strip()

    etiquetas = (
        bloque["Label"]
        .astype(str)
        .str.strip()
        .str.upper()
    )

    # Conservar registros normales
    normales = bloque[etiquetas == "BENIGN"].copy()

    # Seleccionar aproximadamente 1 % de ataques
    ataques = bloque[etiquetas == "SYN"].copy()

    seleccion = generador.random(len(ataques)) < 0.01
    ataques = ataques.iloc[np.flatnonzero(seleccion)].copy()

    total_normal += len(normales)
    total_syn += len(ataques)

    if not normales.empty:
        normales["Label"] = 0
        muestras.append(normales)

    if not ataques.empty:
        ataques["Label"] = 1
        muestras.append(ataques)


# Combinar muestras
df = pd.concat(muestras, ignore_index=True)

faltantes = [
    columna
    for columna in caracteristicas
    if columna not in df.columns
]

if faltantes:
    raise ValueError(
        f"Faltan características requeridas: {faltantes}"
    )

# Preparar características
X = df[caracteristicas].apply(
    pd.to_numeric,
    errors="coerce"
)

X = X.replace([np.inf, -np.inf], np.nan)

y = df["Label"].astype(int)

# Eliminar duplicados exactos dentro de la muestra evaluada
datos = X.copy()
datos["Label"] = y.values
datos = datos.drop_duplicates()

X = datos[caracteristicas]
y = datos["Label"].astype(int)

print("\nRegistros seleccionados antes de eliminar duplicados:")
print(f"Normales: {total_normal:,}")
print(f"SYN flood: {total_syn:,}")

print("\nRegistros únicos utilizados en evaluación:")
print(f"Normales: {(y == 0).sum():,}")
print(f"SYN flood: {(y == 1).sum():,}")


# Evaluar modelo
print("\nEjecutando predicciones...")

predicciones = modelo.predict(X)

print("\n" + "=" * 65)
print("RESULTADOS DE EVALUACIÓN INDEPENDIENTE")
print("=" * 65)

print(f"Exactitud: {accuracy_score(y, predicciones):.4f}")
print(f"Precisión: {precision_score(y, predicciones, zero_division=0):.4f}")
print(f"Sensibilidad: {recall_score(y, predicciones, zero_division=0):.4f}")
print(f"F1-score: {f1_score(y, predicciones, zero_division=0):.4f}")

print("\nMATRIZ DE CONFUSIÓN:")

print(
    confusion_matrix(
        y,
        predicciones,
        labels=[0, 1]
    )
)

print("\nREPORTE DE CLASIFICACIÓN:")

print(
    classification_report(
        y,
        predicciones,
        target_names=["Normal", "SYN flood"],
        zero_division=0
    )
)

print("\nEVALUACIÓN FINALIZADA")