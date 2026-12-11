from pathlib import Path

import numpy as np
import pandas as pd


BASE = Path("data/wan/train")
SALIDA = BASE / "wan_preparado.csv"

ARCHIVOS = [
    BASE / "Syn.csv",
    BASE / "fuentes_adicionales/DrDoS_DNS.csv",
    BASE / "fuentes_adicionales/DrDoS_UDP.csv",
    BASE / "fuentes_adicionales/UDPLag.csv"
]

COLUMNAS_EXCLUIDAS = {
    "Flow ID",
    "Source IP",
    "Destination IP",
    "Timestamp",
    "Label",
    "Unnamed: 0",
    "SimillarHTTP",
    "Source Port",
    "Destination Port"
}

normales = []
ataques = []

print("=" * 60)
print("PREPARACIÓN DE DATOS WAN")
print("=" * 60)

for archivo in ARCHIVOS:

    if not archivo.exists():
        raise FileNotFoundError(archivo)

    print(f"\nProcesando {archivo.name}...")

    for bloque in pd.read_csv(
        archivo,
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

        # Conservar solamente tráfico normal
        normal = bloque[etiquetas == "BENIGN"].copy()

        if not normal.empty:
            normal["Label"] = 0
            normales.append(normal)

        # Seleccionar ataques únicamente del archivo SYN
        if archivo.name.lower() == "syn.csv":

            syn = bloque[etiquetas == "SYN"].copy()

            if not syn.empty:

                # Selección reproducible de una fracción
                muestra = syn.sample(
                    frac=0.01,
                    random_state=42
                )

                if not muestra.empty:
                    muestra["Label"] = 1
                    ataques.append(muestra)

print("\nCombinando registros...")

df_normales = pd.concat(normales, ignore_index=True)
df_ataques = pd.concat(ataques, ignore_index=True)

# Eliminar columnas identificadoras y no utilizadas
columnas_eliminar = [
    columna for columna in df_normales.columns
    if columna in COLUMNAS_EXCLUIDAS and columna != "Label"
]

df_normales = df_normales.drop(columns=columnas_eliminar)
df_ataques = df_ataques.drop(columns=columnas_eliminar)

# Convertir características a valores numéricos
caracteristicas = [
    columna
    for columna in df_normales.columns
    if columna != "Label"
]

for columna in caracteristicas:

    df_normales[columna] = pd.to_numeric(
        df_normales[columna],
        errors="coerce"
    )

    df_ataques[columna] = pd.to_numeric(
        df_ataques[columna],
        errors="coerce"
    )

# Sustituir infinitos por valores faltantes
df_normales = df_normales.replace(
    [np.inf, -np.inf], np.nan
)

df_ataques = df_ataques.replace(
    [np.inf, -np.inf], np.nan
)

# Eliminar duplicados
df_normales = df_normales.drop_duplicates()
df_ataques = df_ataques.drop_duplicates()

# Seleccionar cantidades comparables
cantidad = min(
    len(df_normales),
    len(df_ataques)
)

if cantidad < 2:
    raise ValueError(
        "No hay suficientes registros únicos para preparar los datos."
    )

df_normales = df_normales.sample(
    n=cantidad,
    random_state=42
)

df_ataques = df_ataques.sample(
    n=cantidad,
    random_state=42
)

# Combinar y mezclar
dataset = pd.concat(
    [df_normales, df_ataques],
    ignore_index=True
)

dataset = dataset.sample(
    frac=1,
    random_state=42
).reset_index(drop=True)

# Guardar resultado
dataset.to_csv(SALIDA, index=False)

print("\n" + "=" * 60)
print("DATOS PREPARADOS")
print("=" * 60)

print(f"Registros normales: {len(df_normales):,}")
print(f"Registros SYN flood: {len(df_ataques):,}")
print(f"Total: {len(dataset):,}")
print(f"Características: {len(caracteristicas)}")

print(f"\nArchivo generado: {SALIDA}")
print("\nPREPARACIÓN FINALIZADA")