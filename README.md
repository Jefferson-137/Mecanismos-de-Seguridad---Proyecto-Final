# IDS — Detección de amenazas y anomalías en redes corporativas mediante inteligencia artificial

Prototipo académico de un **sistema de detección de intrusiones (IDS)** basado en aprendizaje automático, orientado a identificar patrones asociados a ataques SYN Flood en redes WAN y eventos de deautenticación o desasociación en redes WLAN.

**Autor:** Jefferson David Ortiz Buitrago · Código 20221020110  
**Asignatura:** Mecanismos de Seguridad Informática  
**Metodología:** CRISP-DM

## 1. Objetivo

Diseñar e implementar un prototipo modular que permita analizar tráfico de red, extraer características, clasificar comportamientos normales y sospechosos, comparar métodos de detección y simular respuestas ante alertas.

El proyecto integra tres enfoques: Random Forest, regresión logística y detección mediante umbrales estáticos. No pretende sustituir un IDS de producción.

## 2. Funcionalidades

- Simulación de escenarios WAN y WLAN mediante datos sintéticos.
- Comparación de clasificadores mediante métricas de desempeño.
- Extracción de características de capturas PCAP mediante Scapy.
- Visualización de datos, resultados, alertas y simulación de monitoreo en Streamlit.
- Clasificación de registros CSV mediante modelos Random Forest previamente entrenados.
- Mitigación simulada de eventos WAN y recomendaciones de protección WLAN.
- Exportación de predicciones en CSV desde el panel.

## 3. Instalación y ejecución rápida

### Requisitos

- Python 3 y pip.
- Terminal (PowerShell o CMD en Windows; terminal en Linux/macOS).
- Dependencias declaradas en `requirements.txt`: NumPy, pandas, scikit-learn, joblib, Streamlit, Matplotlib y Scapy.

Descomprima el archivo del proyecto y abra una terminal dentro de la carpeta que contiene `app.py`.

### Windows (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

Si utiliza CMD, active el entorno con `.venv\Scripts\activate.bat`. Si PowerShell impide la activación, puede ejecutar directamente `.\.venv\Scripts\python.exe -m pip install -r requirements.txt` y luego `.\.venv\Scripts\python.exe -m streamlit run app.py`.

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

Abra en el navegador la dirección que muestra Streamlit (normalmente `http://localhost:8501`). Para detener el servidor, presione Ctrl+C.

**No necesita descargar los datasets para ejecutar la demostración sintética.** El archivo distribuido incluye también los modelos serializados y capturas de prueba. Los datasets completos se requieren para reproducir los entrenamientos y evaluaciones.

### Demostración en consola

```bash
python run_demo.py
```

Genera datos de ambos escenarios, entrena los clasificadores, compara sus resultados y simula diez ventanas de monitoreo con alertas y mitigación.

## 4. Uso del panel interactivo

Seleccione en la barra lateral el escenario WAN o WLAN, ajuste el porcentaje de ventanas de ataque y el umbral del detector estático.

| Pestaña | Función |
| --- | --- |
| 1. Datos | Explorar los registros sintéticos y sus características. |
| 2. Comparación de modelos | Comparar Random Forest, regresión logística y detector estático. |
| 3. Detección en vivo | Simular el monitoreo, visualizar alertas y respuestas; analizar capturas mediante el extractor del escenario. |
| 4. Modelo WAN real | Cargar un CSV compatible con las 77 variables del Random Forest WAN V2. |
| 5. Modelo WLAN real | Cargar un CSV compatible con las cinco variables del modelo experimental de asociación/desasociación. |

En los módulos reales se obtienen predicciones y probabilidades de ataque. Cuando se dispone de etiquetas compatibles, el panel puede mostrar métricas de clasificación. Los resultados pueden descargarse como CSV.

**Importante:** las pestañas de modelos reales reciben características tabulares, no paquetes PCAP directamente. La pestaña de monitoreo utiliza modelos sintéticos; no constituye una captura en vivo de una interfaz de red.

## 5. Arquitectura

```text
Datos sintéticos / capturas PCAP / CSV compatibles
              |
              v
Generación o extracción y preparación de características
              |
              v
       Clasificación (normal / ataque)
              |
              v
 Evaluación, visualización y alertas
              |
              v
       Mitigación simulada
```

El flujo sintético y el flujo de modelos entrenados con datasets reales emplean representaciones diferentes y no son directamente intercambiables.

### Características de las capturas PCAP

Se calculan en ventanas de un segundo.

| WAN (SYN Flood) | WLAN (deautenticación) |
| --- | --- |
| `syn_per_s`: paquetes SYN/s | `deauth_per_s`: tramas de desautenticación por segundo |
| `syn_synack_ratio`: relación SYN/SYN-ACK | `mean_interframe_ms`: intervalo medio entre tramas |
| `unique_src_ips`: IP de origen distintas | `rssi_mean`: intensidad media de señal |
| `mean_pkt_size`: tamaño medio de paquete | `rssi_std`: desviación de la intensidad |
| `half_open_conns`: conexiones semiabiertas estimadas | `unique_dst_macs`: MAC de destino distintas |

## 6. Estructura del proyecto

```text
ids_prototype_sin_data/
├── app.py                     # Panel Streamlit
├── run_demo.py                # Demostración en consola
├── requirements.txt           # Dependencias
├── README.md
├── src/ids/
│   ├── synthetic.py           # Generación de datos sintéticos
│   ├── features.py            # Extracción de características PCAP
│   ├── detector.py            # Clasificadores y registro de alertas
│   ├── evaluate.py            # Métricas y comparación
│   └── mitigation.py          # Respuesta simulada
├── models/
│   ├── wan_random_forest.joblib
│   ├── wan_random_forest_v2.joblib
│   └── wlan_random_forest.joblib
├── data/                      # Directorios para datasets no incluidos
├── prepare_wan.py
├── train_wan.py / train_wan_v2.py
├── evaluate_wan.py / evaluate_wan_v2.py
├── diagnose_wan.py / diagnose_wan_v2.py
├── compare_wan_features.py
├── prepare_wan_test_ui.py
├── prepare_wlan.py
├── train_wlan.py
├── validate_wlan.py
├── inspect_*.py               # Exploración de datos y modelos
├── analyze_wlan.py / dates_wlan.py
├── test_features.py / test_wan.py
├── test_wan_attack.py / test_wlan_attack.py
└── prueba_*.pcap              # Capturas sintéticas de prueba
```

## 7. Reproducción del modelo WAN con datos reales

El dataset utilizado es CIC-DDoS2019, del Canadian Institute for Cybersecurity. Contiene características de flujo calculadas con CICFlowMeter.

### Organización de datos

Descargue los CSV del dataset y ubíquelos con los nombres que esperan los scripts:

```text
data/
└── wan/
    ├── train/
    │   ├── Syn.csv
    │   └── fuentes_adicionales/
    │       ├── DrDoS_DNS.csv
    │       ├── DrDoS_UDP.csv
    │       └── UDPLag.csv
    └── test/
        └── Syn.csv       # Jornada diferente de la de entrenamiento
```

### Procesamiento, entrenamiento y evaluación

Ejecute desde la raíz del proyecto:

```bash
python inspect_wan.py
python inspect_benign.py
python prepare_wan.py
python train_wan.py
python evaluate_wan.py
python train_wan_v2.py
python evaluate_wan_v2.py
python diagnose_wan_v2.py
python compare_wan_features.py
```

La preparación toma tráfico normal de las cuatro fuentes y una muestra reproducible del 1 % de los ataques SYN. Elimina identificadores de flujo, IP, puertos y marcas temporales; convierte las variables a valores numéricos, sustituye infinitos por valores faltantes, elimina duplicados y balancea las clases. Genera `data/wan/train/wan_preparado.csv`.

El entrenamiento utiliza una división estratificada del 75 % para entrenamiento y 25 % para validación. Random Forest tiene 200 árboles y ponderación balanceada de clases. Ambos modelos usan imputación por mediana; la regresión logística incluye estandarización.

| Versión | Variables | Modelo guardado |
| --- | ---: | --- |
| V1 | 79 | `models/wan_random_forest.joblib` |
| V2 | 77 | `models/wan_random_forest_v2.joblib` |

V2 excluye `Flow Bytes/s` y `Packet Length Mean` por diferencias observadas entre jornadas. La evaluación utiliza todos los registros BENIGN y aproximadamente el 1 % de los SYN del segundo archivo, eliminando duplicados.

### Probar el modelo WAN en Streamlit

```bash
python prepare_wan_test_ui.py
python -m streamlit run app.py
```

En la pestaña 4 cargue `data/wan/test/wan_test_streamlit.csv`. Este archivo es una muestra específica para la interfaz, distinta de la utilizada por el script de evaluación del informe. El panel limita a 50.000 registros las cargas mayores mediante muestreo reproducible.

Los encabezados deben coincidir exactamente con las columnas guardadas en el modelo. La columna opcional `Label`, con normal = 0 y ataque = 1 en el CSV preparado, permite evaluar las predicciones.

## 8. Modelo experimental WLAN

La versión del código distribuida incluye procesamiento y entrenamiento sobre registros de asociación/desasociación Wi-Fi, además del extractor PCAP sintético.

Ubique el dataset en `data/wlan/Aassociation-Disassociation_Dataset.csv` (respetando la grafía exacta del archivo).

```bash
python inspect_wlan.py
python prepare_wlan.py
python train_wlan.py
python validate_wlan.py
```

El procesamiento agrupa eventos por dispositivo y minuto, excluye ventanas de etiquetas mixtas y separa temporalmente entrenamiento y prueba con corte el 25 de octubre de 2022.

Variables utilizadas:

- `eventos`
- `asociaciones`
- `desasociaciones`
- `proporcion_desasociaciones`
- `diferencia_eventos`

Random Forest utiliza 200 árboles, profundidad máxima 12, mínimo de cinco muestras por hoja y ponderación balanceada. `validate_wlan.py` selecciona un umbral usando solo entrenamiento y lo evalúa en prueba.

Para utilizar el panel, cargue `data/wlan/wlan_preparado.csv` en la pestaña 5. Si existe la columna `conjunto`, se analizan únicamente los registros de prueba. Las etiquetas `label` permiten calcular métricas.

**Alcance:** aunque el código incluye un artefacto WLAN y una rutina de entrenamiento, el informe final no documenta resultados validados con tráfico real. No deben presentarse métricas WLAN no verificadas ni equiparar estos eventos agregados con la detección directa de tramas de gestión en una red activa.

## 9. Resultados documentados

Resultados del informe final para Random Forest WAN, evaluado con una jornada distinta de la utilizada para entrenar (34.389 registros: 27.227 normales y 7.162 ataques).

| Métrica | V1 | V2 |
| --- | ---: | ---: |
| Exactitud | 79,69 % | 90,89 % |
| Precisión | 86,48 % | 99,19 % |
| Sensibilidad (Recall) | 2,95 % | 56,72 % |
| F1-score | 5,70 % | 72,17 % |
| Verdaderos positivos | 211 | 4.062 |
| Verdaderos negativos | 27.194 | 27.194 |
| Falsos positivos | 33 | 33 |
| Falsos negativos | 6.951 | 3.100 |

La V1 alcanzó 99,81 % de exactitud y F1 en validación interna, pero mostró baja sensibilidad al cambiar de jornada. La V2 mejoró la detección en 53,77 puntos porcentuales sin aumentar las falsas alarmas.

Los resultados V2 son preliminares: la jornada de evaluación también orientó la selección de variables. Aún se requiere una prueba externa no utilizada en el ajuste. El 43,28 % de los ataques quedó sin detectar; por ello el sistema no está listo para producción.

## 10. Pruebas de los extractores

```bash
python test_features.py
python test_wan.py
```

Las pruebas generan capturas sintéticas pequeñas y comprueban con aserciones los valores esperados en tres ventanas. También se distribuyen capturas sintéticas adicionales para probar el panel. Seleccione el escenario correcto antes de cargar una captura.

## 11. Seguridad y limitaciones

- La mitigación WAN funciona por defecto en modo `dry-run`: muestra acciones propuestas sin modificar el firewall.
- El mitigador WLAN genera alertas y recomienda PMF (802.11w); no garantiza bloquear tramas falsificadas.
- Las pruebas sintéticas validan la lógica del prototipo, no su eficacia en entornos reales.
- Los modelos WAN necesitan características CICFlowMeter compatibles; los extractores PCAP de cinco variables no pueden alimentarlos directamente.
- Utilice exclusivamente capturas y redes autorizadas. Cargue archivos joblib únicamente de procedencia confiable.
- Las dependencias no tienen versiones fijadas; si aparece incompatibilidad al cargar modelos serializados, use las versiones originales de entrenamiento o regenere los modelos.
- El prototipo requiere validación externa, integración con captura real y medición de recursos antes de cualquier despliegue operativo.

## 12. Trabajo futuro

- Validar WAN V2 en jornadas y redes no utilizadas durante entrenamiento o ajuste.
- Evaluar el detector WLAN con tráfico real y contrastar el modelo de eventos con capturas de tramas.
- Integrar una extracción de características de flujo compatible con los modelos entrenados.
- Comparar con Snort, Suricata y arquitecturas LSTM/GRU bajo condiciones equivalentes.
- Medir latencia, CPU, memoria y tasas de falsos positivos/negativos en escenarios representativos.

## 13. Referencias

- Informe del proyecto: *Detección de Amenazas y Anomalías en Redes Corporativas mediante Inteligencia Artificial*.
- Sharafaldin et al. (2019). *Developing Realistic Distributed Denial of Service (DDoS) Attack Dataset and Taxonomy*. DOI: 10.1109/CCST.2019.8888419.
- Chapman et al. (2000). *CRISP-DM 1.0: Step-by-step data mining guide*.
- Pedregosa et al. (2011). *Scikit-learn: Machine Learning in Python*. JMLR, 12, 2825–2830.

Proyecto académico y experimental. No se incluye una licencia de distribución específica.
