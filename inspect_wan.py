from pathlib import Path
import pandas as pd

ARCHIVOS = {
    "ENTRENAMIENTO": Path("data/wan/train/Syn.csv"),
    "EVALUACIÓN": Path("data/wan/test/Syn.csv")
}


def analizar_dataset(nombre, ruta):

    print("\n" + "=" * 60)
    print(f"DATASET DE {nombre}")
    print("=" * 60)

    if not ruta.exists():
        print(f"ERROR: No se encontró {ruta}")
        return None

    # Leer encabezados sin cargar todo el archivo
    encabezados = pd.read_csv(ruta, nrows=0)

    columnas = [c.strip() for c in encabezados.columns]

    print(f"\nCantidad de columnas: {len(columnas)}")

    # Buscar columna de clasificación
    columna_label = next(
        (c for c in encabezados.columns if c.strip().lower() == "label"),
        None
    )

    if columna_label is None:
        print("ERROR: No se encontró la columna Label.")
        return None

    conteos = {}
    total = 0

    print("\nAnalizando etiquetas. Espera un momento...")

    # Leer únicamente las etiquetas para ahorrar memoria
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

        for etiqueta, cantidad in etiquetas.value_counts().items():
            conteos[etiqueta] = conteos.get(etiqueta, 0) + int(cantidad)

        total += len(bloque)

    print(f"\nTotal de registros: {total:,}")

    print("\nDistribución de clases:")

    for etiqueta, cantidad in sorted(conteos.items()):

        porcentaje = (cantidad / total) * 100

        print(
            f"{etiqueta}: {cantidad:,} registros "
            f"({porcentaje:.4f}%)"
        )

    return {
        "columnas": columnas,
        "total": total,
        "clases": conteos
    }


resultados = {}

for nombre, ruta in ARCHIVOS.items():
    resultados[nombre] = analizar_dataset(nombre, ruta)


# Comparar estructuras
entrenamiento = resultados["ENTRENAMIENTO"]
evaluacion = resultados["EVALUACIÓN"]

if entrenamiento and evaluacion:

    print("\n" + "=" * 60)
    print("COMPARACIÓN DE ESTRUCTURAS")
    print("=" * 60)

    columnas_train = entrenamiento["columnas"]
    columnas_test = evaluacion["columnas"]

    if columnas_train == columnas_test:

        print("\nCORRECTO: ambos archivos tienen las mismas columnas.")

    else:

        print("\nATENCIÓN: las estructuras son diferentes.")

        solo_train = set(columnas_train) - set(columnas_test)
        solo_test = set(columnas_test) - set(columnas_train)

        print("Columnas exclusivas de entrenamiento:", solo_train)
        print("Columnas exclusivas de evaluación:", solo_test)

    print("\nANÁLISIS FINALIZADO")