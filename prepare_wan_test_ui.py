import pandas as pd
import numpy as np
import joblib

from pathlib import Path

# Rutas
entrada = Path("data/wan/test/Syn.csv")
salida = Path("data/wan/test/wan_test_streamlit.csv")

# Cargar características del modelo V2
contenido = joblib.load(
    "models/wan_random_forest_v2.joblib"
)

columnas = contenido["columnas"]

# Leer únicamente las columnas necesarias
columnas_necesarias = set(columnas) | {"Label"}

muestras = []

print("\n=== PREPARANDO DATASET WAN DE EVALUACIÓN ===")

# Procesar el CSV por partes para ahorrar memoria
lector = pd.read_csv(
    entrada,
    chunksize=50000,
    usecols=lambda c: c.strip() in columnas_necesarias,
    low_memory=False
)

for numero, bloque in enumerate(lector, start=1):

    bloque.columns = bloque.columns.str.strip()

    etiquetas = (
        bloque["Label"]
        .astype(str)
        .str.strip()
        .str.upper()
    )

    normales = bloque[etiquetas == "BENIGN"]

    ataques = bloque[etiquetas == "SYN"]

    # Tomar muestras de cada categoría
    if not normales.empty:

        muestra_normal = normales.sample(
            frac=0.15,
            random_state=42
        )

        muestras.append(muestra_normal)

    if not ataques.empty:

        muestra_ataque = ataques.sample(
            frac=0.0012,
            random_state=42
        )

        muestras.append(muestra_ataque)

    if numero % 10 == 0:
        print(f"Bloques procesados: {numero}")

if not muestras:
    raise ValueError(
        "No se encontraron registros BENIGN o SYN."
    )

# Unir muestras
datos = pd.concat(
    muestras,
    ignore_index=True
)

# Convertir etiquetas a 0 y 1
datos["Label"] = (
    datos["Label"]
    .astype(str)
    .str.strip()
    .str.upper()
    .map({
        "BENIGN": 0,
        "SYN": 1
    })
)

# Convertir características a valores numéricos
for columna in columnas:

    datos[columna] = pd.to_numeric(
        datos[columna],
        errors="coerce"
    )

# Reemplazar infinitos
datos = datos.replace(
    [np.inf, -np.inf],
    np.nan
)

# Eliminar registros duplicados
datos = datos.drop_duplicates(
    subset=columnas + ["Label"]
)

# Guardar solamente las columnas compatibles
datos = datos[columnas + ["Label"]]

datos.to_csv(
    salida,
    index=False
)

print("\n=== PREPARACIÓN FINALIZADA ===")

print("Registros:", len(datos))

print("\nDistribución de clases:")
print(datos["Label"].value_counts())

print("\nArchivo generado:")
print(salida)