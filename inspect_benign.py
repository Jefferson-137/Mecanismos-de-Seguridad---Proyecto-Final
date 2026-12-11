from pathlib import Path
import pandas as pd

CARPETA = Path("data/wan/train/fuentes_adicionales")

ARCHIVOS = [
    "DrDoS_DNS.csv",
    "DrDoS_UDP.csv",
    "UDPLag.csv"
]

resultados = []

print("=" * 65)
print("ANÁLISIS DE TRÁFICO NORMAL - CIC-DDoS2019")
print("=" * 65)

for nombre in ARCHIVOS:

    ruta = CARPETA / nombre

    print(f"\nAnalizando: {nombre}")

    if not ruta.exists():
        print(f"ERROR: No se encontró {ruta}")
        continue

    # Identificar la columna de etiquetas
    encabezados = pd.read_csv(ruta, nrows=0)

    columna_label = next(
        (
            columna
            for columna in encabezados.columns
            if columna.strip().lower() == "label"
        ),
        None
    )

    if columna_label is None:
        print("No se encontró la columna Label.")
        continue

    total = 0
    normales = 0
    ataques = 0

    # Leer solamente etiquetas por bloques
    for bloque in pd.read_csv(
        ruta,
        usecols=[columna_label],
        chunksize=100000
    ):

        etiquetas = (
            bloque[columna_label]
            .astype(str)
            .str.strip()
            .str.upper()
        )

        total += len(etiquetas)

        cantidad_normales = (etiquetas == "BENIGN").sum()

        normales += int(cantidad_normales)

        ataques += len(etiquetas) - int(cantidad_normales)

    porcentaje = (normales / total * 100) if total else 0

    resultados.append({
        "Archivo": nombre,
        "Total": total,
        "BENIGN": normales,
        "Otros": ataques,
        "% BENIGN": round(porcentaje, 4)
    })

    print(f"Total de registros: {total:,}")
    print(f"Registros BENIGN: {normales:,}")
    print(f"Otros registros: {ataques:,}")

print("\n" + "=" * 65)
print("RESUMEN GENERAL")
print("=" * 65)

df = pd.DataFrame(resultados)

if not df.empty:

    print(df.to_string(index=False))

    total_normales = df["BENIGN"].sum()

    print("\nRegistros BENIGN encontrados:", f"{total_normales:,}")

    print(
        "Total potencial incluyendo Syn.csv:",
        f"{total_normales + 392:,}"
    )

else:
    print("No se pudieron analizar los archivos.")

print("\nANÁLISIS FINALIZADO")