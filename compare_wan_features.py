from pathlib import Path

import numpy as np
import pandas as pd


TRAIN = Path("data/wan/train/wan_preparado.csv")
TEST = Path("data/wan/test/Syn.csv")

CARACTERISTICAS = [
    "Inbound",
    "ACK Flag Count",
    "Init_Win_bytes_forward",
    "Flow Bytes/s",
    "Packet Length Mean"
]

print("=" * 65)
print("COMPARACIÓN DE CARACTERÍSTICAS WAN")
print("=" * 65)


# Cargar entrenamiento
train = pd.read_csv(TRAIN)
train.columns = train.columns.str.strip()

train["Origen"] = "Entrenamiento"

train["Clase"] = train["Label"].map({
    0: "Normal",
    1: "SYN flood"
})


# Leer muestra independiente del segundo día
muestras = []
rng = np.random.default_rng(42)

columnas = set(CARACTERISTICAS + ["Label"])

for bloque in pd.read_csv(
    TEST,
    usecols=lambda c: c.strip() in columnas,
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

    normales = bloque[etiquetas == "BENIGN"].copy()
    ataques = bloque[etiquetas == "SYN"].copy()

    seleccion = rng.random(len(ataques)) < 0.01

    ataques = ataques.iloc[np.flatnonzero(seleccion)].copy()

    normales["Clase"] = "Normal"
    ataques["Clase"] = "SYN flood"

    muestras.extend([normales, ataques])


test = pd.concat(muestras, ignore_index=True)
test["Origen"] = "Evaluación"


# Conservar las columnas necesarias
columnas_finales = CARACTERISTICAS + [
    "Origen",
    "Clase"
]

datos = pd.concat(
    [
        train[columnas_finales],
        test[columnas_finales]
    ],
    ignore_index=True
)


# Convertir a valores numéricos
for columna in CARACTERISTICAS:

    datos[columna] = pd.to_numeric(
        datos[columna],
        errors="coerce"
    )

datos = datos.replace(
    [np.inf, -np.inf],
    np.nan
)


# Comparar medianas
print("\nMEDIANAS POR CONJUNTO Y CLASE")
print("-" * 65)

resumen = datos.groupby(
    ["Origen", "Clase"]
)[CARACTERISTICAS].median()

print(resumen.to_string())


# Comparar porcentaje de valores faltantes
print("\nPORCENTAJE DE VALORES FALTANTES")
print("-" * 65)

faltantes = datos.groupby(
    ["Origen", "Clase"]
)[CARACTERISTICAS].apply(
    lambda grupo: grupo.isna().mean() * 100
)

print(faltantes.round(2).to_string())


print("\nCOMPARACIÓN FINALIZADA")