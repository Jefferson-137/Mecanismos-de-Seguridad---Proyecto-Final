import joblib

ruta = "models/wan_random_forest_v2.joblib"

contenido = joblib.load(ruta)

print("\n=== ESTRUCTURA DEL ARCHIVO WAN V2 ===")

print("Tipo:", type(contenido).__name__)

if isinstance(contenido, dict):

    print("\n=== CLAVES DEL DICCIONARIO ===")

    for clave, valor in contenido.items():

        print(
            f"{clave}: {type(valor).__name__}"
        )

        if isinstance(valor, (list, tuple)):

            print(
                f"  Cantidad de elementos: {len(valor)}"
            )

            print(
                f"  Primeros elementos: {valor[:5]}"
            )

        elif hasattr(valor, "named_steps"):

            print(
                "  Componentes:",
                list(valor.named_steps.keys())
            )

            if hasattr(valor, "n_features_in_"):

                print(
                    "  Características esperadas:",
                    valor.n_features_in_
                )

else:

    print(
        "El archivo no contiene un diccionario."
    )