"""Dashboard: streamlit run app.py"""

import sys
import time
import os
import tempfile
import joblib
from pathlib import Path

sys.path.insert(0, "src")

import pandas as pd
import streamlit as st
import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split

from ids import synthetic as syn
from ids.detector import (
    RandomForestDetector,
    LogisticDetector,
    ThresholdDetector,
    Alert
)
from ids.mitigation import WanMitigator, WlanMitigator
from ids.evaluate import compare
from ids.features import syn_flood_features, deauth_features


# ============================================================
# CONFIGURACIÓN
# ============================================================

st.set_page_config(
    page_title="IDS con IA - WLAN/WAN",
    layout="wide"
)

st.title("Detección de amenazas en redes corporativas con IA")

st.caption(
    "Prototipo - Mecanismos de Seguridad Informática | "
    "Deauth (WLAN) y SYN Flood (WAN)"
)


SC = {
    "WAN - SYN flood": {
        "make": syn.make_wan,
        "cols": syn.WAN_FEATURES,
        "thr": ("syn_per_s", 100),
        "mit": WanMitigator(dry_run=True),
        "kind": "syn_flood",
        "src": "IP(s) origen",
        "pcap": syn_flood_features
    },

    "WLAN - Deauth": {
        "make": syn.make_wlan,
        "cols": syn.WLAN_FEATURES,
        "thr": ("deauth_per_s", 10),
        "mit": WlanMitigator(),
        "kind": "deauth",
        "src": "MAC origen",
        "pcap": deauth_features
    }
}


# ============================================================
# BARRA LATERAL
# ============================================================

with st.sidebar:

    name = st.selectbox(
        "Escenario",
        list(SC)
    )

    ratio = st.slider(
        "% de ventanas de ataque",
        5,
        60,
        30
    ) / 100

    thr_val = st.number_input(
        "Umbral del detector estático",
        min_value=0.0,
        value=float(SC[name]["thr"][1])
    )

    st.markdown("---")

    pcap = st.file_uploader(
        "Opcional: analizar tu .pcap real",
        type=["pcap", "pcapng"]
    )


sc = SC[name]


# ============================================================
# DATOS SINTÉTICOS
# ============================================================

@st.cache_data
def get_data(scenario_name, attack_ratio):

    escenario = SC[scenario_name]

    return escenario["make"](
        attack_ratio=attack_ratio
    )


df = get_data(name, ratio)

X = df[sc["cols"]]
y = df["label"]

Xtr, Xte, ytr, yte = train_test_split(
    X,
    y,
    test_size=0.3,
    stratify=y,
    random_state=1
)


# ============================================================
# MODELOS SINTÉTICOS
# ============================================================

dets = [
    RandomForestDetector().train(Xtr, ytr),
    LogisticDetector().train(Xtr, ytr),
    ThresholdDetector(sc["thr"][0], thr_val)
]

rf = dets[0]


# ============================================================
# PESTAÑAS
# ============================================================

tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "1. Datos",
    "2. Comparación de modelos",
    "3. Detección en vivo",
    "4. Modelo WAN real",
    "5. Modelo WLAN real"
])

# ============================================================
# PESTAÑA 1: DATOS
# ============================================================

with tab1:

    st.subheader("Datos de demostración")

    st.write(
        f"{len(df)} ventanas de 1 segundo "
        "(datos sintéticos a nivel de características). "
        f"Ataques: {int(y.sum())}, "
        f"normales: {int((1-y).sum())}"
    )

    f = st.selectbox(
        "Característica",
        sc["cols"]
    )

    fig, ax = plt.subplots(figsize=(7, 3))

    ax.hist(
        df[df.label == 0][f],
        bins=40,
        alpha=0.6,
        label="Normal"
    )

    ax.hist(
        df[df.label == 1][f],
        bins=40,
        alpha=0.6,
        label="Ataque"
    )

    ax.set_xlabel(f)
    ax.legend()

    st.pyplot(fig)
    plt.close(fig)

    st.dataframe(
        df.head(20),
        use_container_width=True
    )


# ============================================================
# PESTAÑA 2: COMPARACIÓN DE MODELOS
# ============================================================

with tab2:

    st.subheader("Comparación de modelos")

    st.info(
        "Esta comparación utiliza datos sintéticos. "
        "No representa el desempeño de los modelos "
        "entrenados con datasets reales."
    )

    res = compare(dets, Xte, yte)

    st.dataframe(
        res,
        use_container_width=True
    )

    st.bar_chart(
        res.set_index("Modelo")[
            ["Precisión", "Sensibilidad (recall)", "F1"]
        ]
    )

    imp = pd.Series(
        rf.model[-1].feature_importances_,
        index=sc["cols"]
    ).sort_values()

    st.write(
        "Importancia de características (Random Forest)"
    )

    st.bar_chart(imp)


# ============================================================
# PESTAÑA 3: DETECCIÓN
# ============================================================

with tab3:

    st.subheader("Detección de amenazas")

    if pcap is not None:

        st.markdown("### Análisis de captura PCAP")

        ruta_temporal = None

        try:

            extension = Path(pcap.name).suffix.lower()

            with tempfile.NamedTemporaryFile(
                delete=False,
                suffix=extension
            ) as archivo_temporal:

                archivo_temporal.write(
                    pcap.getvalue()
                )

                ruta_temporal = archivo_temporal.name

            # Extraer características del escenario seleccionado
            feats = sc["pcap"](ruta_temporal)

        except Exception as error:

            st.error(
                f"No se pudo procesar el archivo: {error}"
            )

            st.stop()

        finally:

            if (
                ruta_temporal is not None
                and os.path.exists(ruta_temporal)
            ):
                os.unlink(ruta_temporal)

        # Verificar resultados
        if feats.empty:

            st.warning(
                "No se encontraron paquetes compatibles "
                "con el escenario seleccionado."
            )

            st.stop()

        stream = feats[sc["cols"]].copy()

        st.success(
            "Archivo procesado correctamente."
        )

        # ----------------------------------------------------
        # RESUMEN DEL PCAP
        # ----------------------------------------------------

        col1, col2 = st.columns(2)

        with col1:

            st.metric(
                "Ventanas analizadas",
                len(stream)
            )

        with col2:

            st.metric(
                "Características extraídas",
                len(stream.columns)
            )

        st.markdown(
            "### Características del tráfico"
        )

        st.dataframe(
            stream,
            use_container_width=True
        )

                # ----------------------------------------------------
        # DETECCIÓN
        # ----------------------------------------------------

        resultados = stream.copy()

        # Obtener la característica del escenario seleccionado
        caracteristica = sc["thr"][0]

        # Aplicar detector experimental por umbral
        resultados["prediccion"] = [
            "Sospechoso" if valor > thr_val else "Normal"
            for valor in stream[caracteristica]
        ]

        # Mostrar información del detector
        st.caption(
            f"Detector experimental por umbral. "
            f"Característica analizada: {caracteristica}. "
            f"Umbral configurado: {thr_val:g}."
        )

        # ----------------------------------------------------
        # RESULTADOS
        # ----------------------------------------------------

        st.markdown(
            "### Resultados de detección"
        )

        st.dataframe(
            resultados,
            use_container_width=True
        )

        total_alertas = int(
            (resultados["prediccion"] == "Sospechoso").sum()
        )

        st.metric(
            "Ventanas sospechosas",
            total_alertas
        )

        if total_alertas > 0:

            st.warning(
                f"Se identificaron {total_alertas} "
                "ventanas que cumplen el criterio de alerta."
            )

        else:

            st.success(
                "No se identificaron ventanas que superen "
                "el criterio de alerta configurado."
            )

        # ----------------------------------------------------
        # DESCARGAR RESULTADOS
        # ----------------------------------------------------

        st.download_button(
            label="Descargar resultados CSV",
            data=resultados.to_csv(
                index=False
            ).encode("utf-8"),
            file_name="resultados_ids.csv",
            mime="text/csv"
        )

        # ----------------------------------------------------
        # ACLARACIÓN SOBRE LOS MODELOS
        # ----------------------------------------------------

        if name == "WLAN - Deauth":

            st.info(
                "Este análisis utiliza un detector experimental "
                "basado en la frecuencia de tramas de "
                "desautenticación. El umbral todavía no ha "
                "sido validado con capturas reales etiquetadas."
            )

        else:

            st.info(
            "El análisis de archivos PCAP WAN utiliza "
            "un detector experimental basado en la "
            "frecuencia de paquetes SYN. "
            "El modelo Random Forest entrenado con "
            "CICDDoS2019 todavía no está integrado "
            "con este extractor de características."
            )

    else:

        stream = Xte.sample(
            30,
            random_state=int(time.time()) % 1000
        )

        st.info(
            "Mostrando 30 ventanas sintéticas de prueba. "
            "Puedes subir un archivo PCAP en la barra lateral."
        )

    # ========================================================
    # MONITOREO SIMULADO
    # ========================================================

    st.markdown("---")

    st.subheader("Monitoreo de ventanas")

    if st.button("Iniciar monitoreo"):

        ph = st.empty()
        log = st.container()

        scores = []

        # Usar umbral WLAN cuando se analiza un PCAP WLAN
        detector_pcap = pcap is not None

        for i, (_, row) in enumerate(stream.iterrows()):

            if detector_pcap:

                p = float(
                row[sc["thr"][0]] > thr_val
                )

            else:

                # Modelo sintético existente
                p = float(
                    rf.predict_proba(
                        row.to_frame().T
                    )[0]
                )

            scores.append(p)

            # -----------------------------------------------
            # GRÁFICA
            # -----------------------------------------------

            fig, ax = plt.subplots(
                figsize=(8, 2.5)
            )

            ax.plot(
                scores,
                marker="o"
            )

            ax.axhline(
                0.5,
                linestyle="--",
                color="red"
            )

            ax.set_ylim(-0.05, 1.05)

            if detector_pcap:

                ax.set_ylabel(
                    "Indicador de alerta"
                )

            else:

                ax.set_ylabel(
                    "Score de ataque"
                )

            ax.set_xlabel(
                "Ventana analizada"
            )

            ph.pyplot(fig)

            plt.close(fig)

            # -----------------------------------------------
            # GENERAR ALERTAS
            # -----------------------------------------------

            if p >= 0.5:

                alerta = Alert(
                    sc["kind"],
                    time.time(),
                    sc["src"],
                    p
                )

                with log:

                    st.error(
                        f"Ventana {i}: ALERTA {alerta.type}"
                    )

                    if detector_pcap:

                        st.write(
                        sc["thr"][0] + ":",
                        row[sc["thr"][0]]
                        )

                    for linea in sc["mit"].apply(alerta):

                        st.code(
                            linea,
                            language="bash"
                        )

            # Animación de demostración
            time.sleep(0.4)

# ============================================================
# PESTAÑA 4: MODELO WAN ENTRENADO CON DATOS REALES
# ============================================================

with tab4:

    st.subheader("Modelo WAN - Random Forest V2")

    st.write(
        "Evaluación experimental del modelo Random Forest "
        "entrenado con el dataset CICDDoS2019."
    )

    st.info(
        "Este módulo utiliza el modelo entrenado con datos "
        "reales. Requiere archivos CSV compatibles con las "
        "77 características de CICDDoS2019. "
        "No procesa directamente archivos PCAP."
    )

    @st.cache_resource
    def cargar_modelo_wan():

        contenido = joblib.load(
            "models/wan_random_forest_v2.joblib"
        )

        return (
            contenido["modelo"],
            contenido["columnas"]
        )

    try:

        modelo_wan, columnas_wan = cargar_modelo_wan()

        st.success(
            "Modelo Random Forest WAN V2 cargado correctamente."
        )

        st.metric(
            "Características del modelo",
            len(columnas_wan)
        )

    except Exception as error:

        st.error(
            f"No se pudo cargar el modelo WAN: {error}"
        )

        st.stop()

    archivo_csv = st.file_uploader(
        "Cargar dataset WAN en formato CSV",
        type=["csv"],
        key="wan_real_csv"
    )

    if archivo_csv is not None:

        try:

            datos = pd.read_csv(
                archivo_csv,
                low_memory=False
            )

            st.write(
                "Registros cargados:",
                len(datos)
            )

            # Limitar la cantidad para una prueba inicial
            if len(datos) > 50000:

                st.warning(
                    "Para esta prueba se utilizarán "
                    "50.000 registros seleccionados "
                    "de forma reproducible."
                )

                datos = datos.sample(
                    n=50000,
                    random_state=42
                )

            # Verificar características requeridas
            faltantes = [
                columna
                for columna in columnas_wan
                if columna not in datos.columns
            ]

            if faltantes:

                st.error(
                    "El archivo no contiene todas las "
                    "características esperadas."
                )

                st.write(
                    "Columnas faltantes:",
                    faltantes
                )

            else:

                # Seleccionar las 77 características
                X_real = datos[columnas_wan].copy()

                # Convertir los datos a formato numérico
                X_real = X_real.apply(
                    pd.to_numeric,
                    errors="coerce"
                )

                # Reemplazar valores infinitos
                X_real = X_real.replace(
                    [float("inf"), float("-inf")],
                    float("nan")
                )

                # Obtener predicciones
                predicciones = modelo_wan.predict(
                    X_real
                )

                probabilidades = modelo_wan.predict_proba(
                    X_real
                )[:, 1]

                resultados_wan = datos.copy()

                resultados_wan["prediccion_ids"] = predicciones

                resultados_wan["probabilidad_ataque"] = (
                    probabilidades
                )

                resultados_wan["clasificacion"] = [
                    "Ataque SYN Flood" if pred == 1
                    else "Normal"
                    for pred in predicciones
                ]

                # Resumen
                normales = int(
                    (predicciones == 0).sum()
                )

                ataques = int(
                    (predicciones == 1).sum()
                )

                st.markdown(
                    "### Resultados de clasificación"
                )

                col1, col2, col3 = st.columns(3)

                with col1:

                    st.metric(
                        "Registros analizados",
                        len(resultados_wan)
                    )

                with col2:

                    st.metric(
                        "Tráfico normal",
                        normales
                    )

                with col3:

                    st.metric(
                        "Posibles ataques",
                        ataques
                    )

                st.markdown(
                    "### Predicciones del modelo"
                )

                st.dataframe(
                    resultados_wan[
                        [
                            "prediccion_ids",
                            "probabilidad_ataque",
                            "clasificacion"
                        ]
                    ].head(100),
                    use_container_width=True
                )

                # Descargar resultados
                st.download_button(
                    label="Descargar predicciones WAN",
                    data=resultados_wan.to_csv(
                        index=False
                    ).encode("utf-8"),
                    file_name="predicciones_wan_real.csv",
                    mime="text/csv"
                )

                st.caption(
                    "Estas son predicciones del modelo V2. "
                    "Para evaluar su exactitud y sensibilidad "
                    "se necesitan etiquetas reales que no hayan "
                    "sido utilizadas durante el entrenamiento "
                    "ni el ajuste del modelo."
                )

                                # Comparar predicciones con etiquetas disponibles
                if "Label" in datos.columns:

                    from sklearn.metrics import (
                        accuracy_score,
                        precision_score,
                        recall_score,
                        f1_score,
                        confusion_matrix
                    )

                    etiquetas = pd.to_numeric(
                    datos["Label"],
                     errors="coerce"
                    )

                    if etiquetas.notna().all() and etiquetas.isin([0, 1]).all():

                        st.markdown(
                            "### Comparación con etiquetas reales"
                        )

                        col1, col2, col3, col4 = st.columns(4)

                        with col1:
                            st.metric(
                                "Exactitud",
                                f"{accuracy_score(etiquetas, predicciones):.2%}"
                            )

                        with col2:
                            st.metric(
                                "Precisión",
                                f"{precision_score(etiquetas, predicciones, zero_division=0):.2%}"
                            )

                        with col3:
                            st.metric(
                                "Sensibilidad",
                                f"{recall_score(etiquetas, predicciones, zero_division=0):.2%}"
                            )

                        with col4:
                            st.metric(
                                "F1-score",
                                f"{f1_score(etiquetas, predicciones, zero_division=0):.2%}"
                            )

                        matriz = confusion_matrix(
                            etiquetas,
                            predicciones,
                            labels=[0, 1]
                        )

                        matriz_df = pd.DataFrame(
                            matriz,
                            index=["Real normal", "Real ataque"],
                            columns=["Predicho normal", "Predicho ataque"]
                        )

                        st.write("Matriz de confusión")

                        st.dataframe(
                            matriz_df,
                            use_container_width=True
                        )

                        st.warning(
                            "Si el archivo contiene datos utilizados "
                            "durante el entrenamiento o ajuste, "
                            "estas métricas no representan una "
                            "validación independiente."
                        )

        except Exception as error:

            st.error(
                f"Error al analizar el CSV: {error}"
            )

# ============================================================
# PESTAÑA 5: MODELO WLAN ENTRENADO CON DATOS REALES
# ============================================================

with tab5:

    st.subheader("Modelo WLAN - Random Forest")

    st.write(
        "Evaluación experimental del modelo entrenado "
        "con registros de asociación y desasociación Wi-Fi."
    )

    st.info(
        "Este modelo utiliza características de eventos "
        "de asociación y desasociación. No procesa "
        "directamente tramas de desautenticación PCAP."
    )

    @st.cache_resource
    def cargar_modelo_wlan():

        contenido = joblib.load(
            "models/wlan_random_forest.joblib"
        )

        return (
            contenido["modelo"],
            contenido["features"]
        )

    try:

        modelo_wlan, columnas_wlan = cargar_modelo_wlan()

        st.success(
            "Modelo Random Forest WLAN cargado correctamente."
        )

        st.metric(
            "Características del modelo",
            len(columnas_wlan)
        )

    except Exception as error:

        st.error(
            f"No se pudo cargar el modelo WLAN: {error}"
        )

        st.stop()

    archivo_wlan = st.file_uploader(
        "Cargar dataset WLAN en formato CSV",
        type=["csv"],
        key="wlan_real_csv"
    )

    if archivo_wlan is not None:

        try:

            datos_wlan = pd.read_csv(
                archivo_wlan,
                low_memory=False
            )

            st.write(
                "Registros cargados:",
                len(datos_wlan)
            )

            # Utilizar el conjunto de prueba, si existe
            if "conjunto" in datos_wlan.columns:

                datos_wlan = datos_wlan[
                    datos_wlan["conjunto"] == "test"
                ].copy()

                st.info(
                    "Se utilizarán únicamente los registros "
                    "del conjunto de prueba temporal."
                )

            # Verificar características
            faltantes = [
                columna
                for columna in columnas_wlan
                if columna not in datos_wlan.columns
            ]

            if faltantes:

                st.error(
                    "Faltan características requeridas:"
                )

                st.write(faltantes)

            elif datos_wlan.empty:

                st.warning(
                    "No hay registros disponibles para evaluar."
                )

            else:

                X_wlan = datos_wlan[columnas_wlan].copy()

                # Predicciones
                predicciones = modelo_wlan.predict(X_wlan)

                probabilidades = modelo_wlan.predict_proba(
                    X_wlan
                )[:, 1]

                resultados_wlan = datos_wlan.copy()

                resultados_wlan["prediccion_ids"] = predicciones

                resultados_wlan["probabilidad_ataque"] = (
                    probabilidades
                )

                resultados_wlan["clasificacion"] = [
                    "Ataque" if p == 1 else "Normal"
                    for p in predicciones
                ]

                # Resumen
                st.markdown(
                    "### Resultados de clasificación"
                )

                col1, col2, col3 = st.columns(3)

                with col1:

                    st.metric(
                        "Registros analizados",
                        len(resultados_wlan)
                    )

                with col2:

                    st.metric(
                        "Tráfico normal",
                        int((predicciones == 0).sum())
                    )

                with col3:

                    st.metric(
                        "Posibles ataques",
                        int((predicciones == 1).sum())
                    )

                # Mostrar resultados
                st.markdown(
                    "### Predicciones WLAN"
                )

                st.dataframe(
                    resultados_wlan[
                        [
                            "prediccion_ids",
                            "probabilidad_ataque",
                            "clasificacion"
                        ]
                    ].head(100),
                    use_container_width=True
                )

                # Evaluación con etiquetas reales
                if "label" in datos_wlan.columns:

                    from sklearn.metrics import (
                        accuracy_score,
                        precision_score,
                        recall_score,
                        f1_score,
                        confusion_matrix
                    )

                    etiquetas = datos_wlan["label"]

                    st.markdown(
                        "### Evaluación del modelo WLAN"
                    )

                    c1, c2, c3, c4 = st.columns(4)

                    with c1:

                        st.metric(
                            "Exactitud",
                            f"{accuracy_score(etiquetas, predicciones):.2%}"
                        )

                    with c2:

                        st.metric(
                            "Precisión",
                            f"{precision_score(etiquetas, predicciones, zero_division=0):.2%}"
                        )

                    with c3:

                        st.metric(
                            "Sensibilidad",
                            f"{recall_score(etiquetas, predicciones, zero_division=0):.2%}"
                        )

                    with c4:

                        st.metric(
                            "F1-score",
                            f"{f1_score(etiquetas, predicciones, zero_division=0):.2%}"
                        )

                    matriz = confusion_matrix(
                        etiquetas,
                        predicciones,
                        labels=[0, 1]
                    )

                    matriz_df = pd.DataFrame(
                        matriz,
                        index=["Real normal", "Real ataque"],
                        columns=["Predicho normal", "Predicho ataque"]
                    )

                    st.markdown(
                        "### Matriz de confusión"
                    )

                    st.dataframe(
                        matriz_df,
                        use_container_width=True
                    )

                # Descargar predicciones
                st.download_button(
                    label="Descargar predicciones WLAN",
                    data=resultados_wlan.to_csv(
                        index=False
                    ).encode("utf-8"),
                    file_name="predicciones_wlan.csv",
                    mime="text/csv"
                )

                st.warning(
                    "Resultados experimentales obtenidos "
                    "con un conjunto de datos específico. "
                    "Se requiere validación adicional antes "
                    "de extrapolarlos a redes reales."
                )

        except Exception as error:

            st.error(
                f"Error al analizar el dataset WLAN: {error}"
            )