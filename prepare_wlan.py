import pandas as pd
from pathlib import Path

# Rutas
entrada = Path("data/wlan/Aassociation-Disassociation_Dataset.csv")
salida = Path("data/wlan/wlan_preparado.csv")

# Cargar datos
df = pd.read_csv(entrada)

# Convertir fechas
df["fecha"] = pd.to_datetime(
    df["@timestamp"],
    format="%b %d, %Y @ %H:%M:%S.%f",
    errors="coerce"
)

df = df.dropna(subset=["fecha"])
df = df.sort_values("fecha")

# Crear ventanas de un minuto
df["minuto"] = df["fecha"].dt.floor("min")

# Identificar eventos
df["es_asociacion"] = (
    df["association"] == "associated"
).astype(int)

df["es_desasociacion"] = (
    df["association"] == "disassociated"
).astype(int)

df["es_ataque"] = (
    df["dataType"] == "attack"
).astype(int)

# Agrupar eventos por dispositivo y minuto
grupo = df.groupby(
    ["mac_address", "minuto"],
    sort=True
)

datos = grupo.agg(
    eventos=("association", "size"),
    asociaciones=("es_asociacion", "sum"),
    desasociaciones=("es_desasociacion", "sum"),
    ataques=("es_ataque", "sum"),
).reset_index()

# Identificar ventanas con etiquetas mezcladas
datos["mixta"] = (
    (datos["ataques"] > 0)
    & (datos["ataques"] < datos["eventos"])
)

print("Ventanas totales:", len(datos))
print("Ventanas mixtas:", datos["mixta"].sum())

# Excluir ventanas que mezclan tráfico normal y ataques
datos = datos[~datos["mixta"]].copy()

# Crear etiqueta
datos["label"] = (datos["ataques"] > 0).astype(int)

# Crear características
datos["proporcion_desasociaciones"] = (
    datos["desasociaciones"] / datos["eventos"]
)

datos["diferencia_eventos"] = (
    datos["desasociaciones"] - datos["asociaciones"]
)

# Separar por fechas
fecha_corte = pd.Timestamp("2022-10-25")

datos["conjunto"] = "train"

datos.loc[
    datos["minuto"] >= fecha_corte,
    "conjunto"
] = "test"

# Seleccionar columnas finales
columnas = [
    "minuto",
    "conjunto",
    "eventos",
    "asociaciones",
    "desasociaciones",
    "proporcion_desasociaciones",
    "diferencia_eventos",
    "label"
]

datos = datos[columnas]

# Guardar CSV
datos.to_csv(salida, index=False)

print("\n=== DATOS PREPARADOS ===")
print("Total de ventanas:", len(datos))

print("\n=== ENTRENAMIENTO Y PRUEBA ===")
print(
    pd.crosstab(
        datos["conjunto"],
        datos["label"]
    )
)

print("\n=== ARCHIVO GENERADO ===")
print(salida)