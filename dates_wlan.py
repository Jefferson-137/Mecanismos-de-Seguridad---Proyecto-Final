import pandas as pd

ruta = "data/wlan/Aassociation-Disassociation_Dataset.csv"

df = pd.read_csv(ruta)

df["fecha"] = pd.to_datetime(
    df["@timestamp"],
    format="%b %d, %Y @ %H:%M:%S.%f",
    errors="coerce"
)

print("\n=== FECHAS INVÁLIDAS ===")
print(df["fecha"].isna().sum())

print("\n=== PERIODO DEL DATASET ===")
print("Inicio:", df["fecha"].min())
print("Fin:", df["fecha"].max())

df["dia"] = df["fecha"].dt.date

print("\n=== ATAQUES Y TRÁFICO NORMAL POR DÍA ===")
print(
    pd.crosstab(df["dia"], df["dataType"]).to_string()
)

print("\n=== CANTIDAD DE DÍAS ===")
print(df["dia"].nunique())