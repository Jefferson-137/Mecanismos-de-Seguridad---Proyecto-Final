import sys
from pathlib import Path

from scapy.all import RadioTap, Dot11, Dot11Deauth, wrpcap

sys.path.insert(0, "src")

from ids.features import deauth_features


# Direcciones MAC utilizadas únicamente para esta prueba
AP = "02:00:00:00:00:01"
CLIENTE = "02:00:00:00:00:02"

# Crear tramas inalámbricas de prueba
paquetes = []

# Ventana 0: tráfico normal
p1 = RadioTap() / Dot11(
    type=2,
    subtype=0,
    addr1=CLIENTE,
    addr2=AP,
    addr3=AP
)
p1.time = 1000.0
paquetes.append(p1)

# Ventana 1: trama de desautenticación
p2 = RadioTap() / Dot11(
    type=0,
    subtype=12,
    addr1=CLIENTE,
    addr2=AP,
    addr3=AP
) / Dot11Deauth(reason=7)

p2.time = 1001.0
paquetes.append(p2)

# Ventana 2: tráfico normal
p3 = RadioTap() / Dot11(
    type=2,
    subtype=0,
    addr1=CLIENTE,
    addr2=AP,
    addr3=AP
)
p3.time = 1002.0
paquetes.append(p3)

# Guardar captura de prueba
archivo = Path("prueba_wlan.pcap")
wrpcap(str(archivo), paquetes)

print("Archivo PCAP generado correctamente.")

# Analizar la captura con nuestro extractor
resultado = deauth_features(str(archivo))

print("\nResultados del análisis WLAN:")
print(resultado.to_string(index=False))

# Comprobar el resultado esperado
assert len(resultado) == 3, "Se esperaban tres ventanas."
assert resultado["deauth_per_s"].tolist() == [0, 1, 0], (
    "Los eventos detectados no coinciden con la prueba."
)

print("\nPRUEBA SUPERADA: el extractor reconoce las tres ventanas.")