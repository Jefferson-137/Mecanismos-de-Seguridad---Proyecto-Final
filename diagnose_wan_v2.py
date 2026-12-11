import joblib
import pandas as pd
from pathlib import Path


RUTA_MODELO = Path("models/wan_random_forest_v2.joblib")

print("=" * 65)
print("DIAGNÓSTICO DEL MODELO RANDOM FOREST")
print("=" * 65)

# Cargar modelo
paquete = joblib.load(RUTA_MODELO)

modelo = paquete["modelo"]
columnas = paquete["columnas"]

# Obtener clasificador Random Forest
clasificador = modelo.named_steps[
    "randomforestclassifier"
]

# Obtener importancia de características
importancias = clasificador.feature_importances_

# Organizar resultados
df = pd.DataFrame({
    "Caracteristica": columnas,
    "Importancia": importancias
})

df = df.sort_values(
    by="Importancia",
    ascending=False
)

print("\n20 CARACTERÍSTICAS MÁS IMPORTANTES:")
print(df.head(20).to_string(index=False))

print("\nIMPORTANCIA ACUMULADA:")

for n in [5, 10, 20]:

    acumulado = df.head(n)["Importancia"].sum()

    print(
        f"Primeras {n} características: "
        f"{acumulado * 100:.2f}%"
    )

print("\nDIAGNÓSTICO FINALIZADO")
