import pandas as pd

ruta = "data/wlan/Aassociation-Disassociation_Dataset.csv"

df = pd.read_csv(ruta, low_memory=False)

print("\n=== INFORMACIÓN DEL DATASET WLAN ===")
print("Filas:", len(df))
print("Columnas:", len(df.columns))

print("\n=== NOMBRES DE COLUMNAS ===")
print(df.columns.tolist())

print("\n=== PRIMEROS 5 REGISTROS ===")
print(df.head().to_string(index=False))

print("\n=== VALORES DE LAS ÚLTIMAS COLUMNAS ===")
for columna in df.columns[-3:]:
    print(f"\n{columna}:")
    print(df[columna].value_counts(dropna=False).head(10))
    