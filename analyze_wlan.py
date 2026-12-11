import pandas as pd

ruta = "data/wlan/Aassociation-Disassociation_Dataset.csv"

df = pd.read_csv(ruta, low_memory=False)

print("\n=== COLUMNAS ===")
print(df.columns.tolist())

print("\n=== PRIMEROS REGISTROS ===")
print(df.head(10).to_string(index=False))

print("\n=== EVENTOS SEGÚN TIPO DE TRÁFICO ===")
print(pd.crosstab(df["association"], df["dataType"]))

print("\n=== DISPOSITIVOS SEGÚN TIPO DE TRÁFICO ===")
print(pd.crosstab(df["mac_address"], df["dataType"]))

print("\n=== VALORES FALTANTES ===")
print(df.isnull().sum())