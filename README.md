# Prototipo: detección de amenazas en redes corporativas con IA

Proyecto de *Mecanismos de Seguridad Informática*. Detecta **ataques de deautenticación (WLAN)** y
**SYN flood (WAN)** con aprendizaje automático y compara contra un detector estático tipo firma.

El repositorio tiene dos líneas de trabajo:

1. **Prototipo con datos sintéticos** (`run_demo.py`, `app.py`): valida el pipeline completo
   (datos → modelo → comparación → alerta → mitigación).
2. **Entrenamiento con datos reales** para WAN (SYN flood) usando **CIC-DDoS2019**, con evaluación
   independiente sobre un segundo conjunto de capturas. Para WLAN ya hay un dataset en exploración.

## Estado actual

| Componente | Estado |
|---|---|
| Demo en consola y dashboard (datos sintéticos) | Funcional |
| Extractores desde `.pcap` (scapy) para WLAN y WAN | Funcionales, validados con capturas sintéticas pequeñas (`test_features.py`, `test_wan.py`) |
| Modelo WAN entrenado con CIC-DDoS2019 (v1 y v2) | Entrenado y con evaluación independiente |
| Modelo WLAN con datos reales | Pendiente (dataset en exploración con `inspect_wlan.py`) |
| Uso del modelo CIC-DDoS2019 dentro del dashboard | Pendiente (el dashboard aún usa los modelos sintéticos) |

## Instalación

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows   (Linux/macOS: source .venv/bin/activate)
pip install -r requirements.txt
```

> `scapy` solo se necesita para leer `.pcap` y para correr las pruebas de los extractores.

## Ejecutar el prototipo sintético

```bash
python run_demo.py        # demo en consola
streamlit run app.py      # dashboard interactivo
```

El dashboard permite elegir escenario (WAN SYN flood / WLAN deauth), ajustar el porcentaje de ataques y
el umbral del detector estático, comparar modelos y simular monitoreo en vivo con mitigación.
También acepta subir un `.pcap` propio, que se procesa con los extractores de `src/ids/features.py`.

Para probar los extractores de `.pcap`:

```bash
python test_features.py   # WLAN: genera prueba_wlan.pcap y verifica las ventanas de deauth
python test_wan.py        # WAN: genera prueba_wan.pcap y verifica SYN y conexiones semiabiertas
```

## Datos (no incluidos en el repositorio)

La carpeta `data/` no se sube porque los CSV de CIC-DDoS2019 pesan demasiado. Para reproducir los
entrenamientos hay que descargarlos (CIC-DDoS2019, Canadian Institute for Cybersecurity) y dejarlos así:

```
data/
├── wan/
│   ├── train/
│   │   ├── Syn.csv                       # ataques SYN + tráfico BENIGN (conjunto de entrenamiento)
│   │   ├── fuentes_adicionales/          # solo se usa su tráfico BENIGN
│   │   │   ├── DrDoS_DNS.csv
│   │   │   ├── DrDoS_UDP.csv
│   │   │   └── UDPLag.csv
│   │   └── wan_preparado.csv             # lo genera prepare_wan.py
│   └── test/
│       └── Syn.csv                       # Syn.csv del segundo día, solo para evaluación independiente
└── wlan/
    └── Aassociation-Disassociation_Dataset.csv   # nombre tal cual lo espera inspect_wlan.py
```

## Pipeline WAN con datos reales (CIC-DDoS2019)

Ejecutar desde la raíz del proyecto, en este orden:

```bash
python inspect_wan.py            # 1. distribución de clases y verificación de columnas train vs test
python inspect_benign.py         # 2. cuánto tráfico BENIGN hay en las fuentes adicionales
python prepare_wan.py            # 3. genera data/wan/train/wan_preparado.csv
python train_wan_v2.py           # 4. entrena Random Forest y Regresión logística; guarda models/wan_random_forest_v2.joblib
python evaluate_wan_v2.py        # 5. evaluación independiente con data/wan/test/Syn.csv
python diagnose_wan_v2.py        # 6. importancia de características del Random Forest
python compare_wan_features.py   # análisis: medianas y faltantes de características clave, train vs test
```

**Preparación de datos (`prepare_wan.py`).** Se leen los CSV por bloques (son archivos grandes). El tráfico
`BENIGN` se toma de los cuatro archivos y los ataques `SYN` solo de `Syn.csv` (muestra reproducible del 1 %).
Se eliminan columnas identificadoras (IPs, puertos, Flow ID, Timestamp), se convierten las características a
numéricas, se reemplazan infinitos por valores faltantes, se quitan duplicados y se balancean las clases
(misma cantidad de normales y ataques).

**Entrenamiento (`train_wan_v2.py`).** División 75 % entrenamiento / 25 % validación estratificada. Dos
modelos: Random Forest (200 árboles, `class_weight="balanced"`) y Regresión logística como línea base lineal.
Ambos usan imputación por mediana; la regresión logística además estandariza. Se guarda el Random Forest
junto con la lista de columnas y metadatos.

**Evaluación (`evaluate_wan_v2.py`).** Se evalúa sobre un archivo distinto al de entrenamiento: todos los
registros `BENIGN` y una muestra de ~1 % de los `SYN` de `data/wan/test/Syn.csv`, sin duplicados exactos.
Reporta exactitud, precisión, sensibilidad, F1, matriz de confusión y reporte por clase.

### Versiones del modelo

| Versión | Características | Archivos |
|---|---|---|
| v1 | 79 (todas las de CIC-DDoS2019 tras la limpieza) | `train_wan.py`, `evaluate_wan.py`, `diagnose_wan.py` → `models/wan_random_forest.joblib` |
| v2 | 77 (excluye `Flow Bytes/s` y `Packet Length Mean`) | `train_wan_v2.py`, `evaluate_wan_v2.py`, `diagnose_wan_v2.py` → `models/wan_random_forest_v2.joblib` |

Las versiones v1 se conservan para poder comparar. `compare_wan_features.py` sirve para revisar cómo se
comportan características como `Flow Bytes/s` y `Packet Length Mean` entre el conjunto de entrenamiento y el
de evaluación.

### Resultados

_Pendiente: completar con la salida de `train_wan_v2.py` y `evaluate_wan_v2.py`._

| Modelo | Conjunto | Accuracy | Precisión | Recall | F1 |
|---|---|---|---|---|---|
| Random Forest v2 | Validación (25 %) | – | – | – | – |
| Regresión logística v2 | Validación (25 %) | – | – | – | – |
| Random Forest v2 | Evaluación independiente | – | – | – | – |

## Exploración WLAN

`inspect_wlan.py` carga `data/wlan/Aassociation-Disassociation_Dataset.csv` y muestra número de filas y
columnas, nombres, primeros registros y los valores de las últimas columnas (etiquetas). Aún no hay un modelo
WLAN entrenado con datos reales.

## Estructura

```
src/ids/synthetic.py     datos sintéticos a nivel de características (para probar el pipeline)
src/ids/features.py      extractores desde .pcap reales (scapy): syn_flood_features, deauth_features
src/ids/detector.py      Detector (abstracta) -> RandomForest, Regresión logística, Umbral estático
src/ids/mitigation.py    Mitigator -> WanMitigator (iptables, dry-run), WlanMitigator (alerta + PMF)
src/ids/evaluate.py      precisión, sensibilidad, F1, falsos positivos, latencia
run_demo.py / app.py     demo en consola / dashboard (datos sintéticos)

prepare_wan.py           arma el dataset de entrenamiento WAN desde CIC-DDoS2019
train_wan.py / _v2.py    entrenamiento de los modelos WAN (v1 / v2)
evaluate_wan.py / _v2.py evaluación independiente de los modelos WAN
diagnose_wan.py / _v2.py importancia de características del Random Forest
inspect_wan.py           clases y estructura de los CSV WAN (train vs test)
inspect_benign.py        conteo de tráfico BENIGN en las fuentes adicionales
compare_wan_features.py  comparación de características entre entrenamiento y evaluación
inspect_wlan.py          exploración del dataset WLAN
test_features.py         prueba del extractor WLAN con una captura sintética
test_wan.py              prueba del extractor WAN con una captura sintética
models/                  modelos entrenados (.joblib)
data/                    datos de entrenamiento y evaluación (no incluidos, ver arriba)
```

## Características usadas

- **Prototipo sintético / extractores `.pcap`** (ventanas de 1 s):
  - WAN: `syn_per_s`, `syn_synack_ratio`, `unique_src_ips`, `mean_pkt_size`, `half_open_conns`
  - WLAN: `deauth_per_s`, `mean_interframe_ms`, `rssi_mean`, `rssi_std`, `unique_dst_macs`
- **Modelo WAN con CIC-DDoS2019**: características de flujo calculadas por CICFlowMeter (duración, paquetes,
  longitudes, tiempos entre paquetes, banderas TCP, etc.). 79 en v1 y 77 en v2.

## Alcance y límites (importante)

- El prototipo sintético sirve para validar el pipeline, **no** como resultado científico.
- El modelo WAN entrenado con CIC-DDoS2019 es **experimental**: usa características de flujo (CSV de
  CICFlowMeter), distintas de las ventanas de 1 s que producen los extractores de `features.py`, así que
  **no se puede aplicar directamente a una captura `.pcap` propia** sin generar antes esas mismas
  características de flujo.
- Por eso el dashboard, al analizar un `.pcap`, usa el modelo entrenado con datos sintéticos y sus
  predicciones no están validadas con tráfico real.
- La evaluación independiente usa un archivo distinto al de entrenamiento, pero del mismo dataset; no
  equivale a probar en una red distinta.
- La mitigación WAN corre en *dry-run* por defecto (solo imprime los comandos de iptables). Si se desactiva,
  hacerlo únicamente en un laboratorio aislado.
- Siguiente paso: entrenar el detector WLAN con datos reales y/o capturas propias en un laboratorio aislado
  (otros datasets públicos posibles: AWID, CIC-IDS2017) y conectar el modelo WAN real al dashboard.
