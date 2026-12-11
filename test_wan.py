import sys
from pathlib import Path

from scapy.all import IP, TCP, wrpcap

sys.path.insert(0, "src")

from ids.features import syn_flood_features


# Direcciones utilizadas únicamente para la prueba
CLIENTE = "192.0.2.10"
SERVIDOR = "192.0.2.20"

paquetes = []

# Ventana 0: conexión TCP de prueba
p1 = IP(src=CLIENTE, dst=SERVIDOR) / TCP(
    sport=50000,
    dport=80,
    flags="S"
)
p1.time = 1000.0
paquetes.append(p1)

p2 = IP(src=SERVIDOR, dst=CLIENTE) / TCP(
    sport=80,
    dport=50000,
    flags="SA"
)
p2.time = 1000.1
paquetes.append(p2)

# Ventana 1: varios paquetes SYN sin respuesta
for i in range(3):
    paquete = IP(
        src=f"192.0.2.{30 + i}",
        dst=SERVIDOR
    ) / TCP(
        sport=51000 + i,
        dport=80,
        flags="S"
    )

    paquete.time = 1001.0 + i * 0.1
    paquetes.append(paquete)

# Ventana 2: paquete TCP sin bandera SYN
p3 = IP(src=CLIENTE, dst=SERVIDOR) / TCP(
    sport=50000,
    dport=80,
    flags="A"
)
p3.time = 1002.0
paquetes.append(p3)

# Guardar PCAP
archivo = Path("prueba_wan.pcap")
wrpcap(str(archivo), paquetes)

print("Archivo PCAP WAN generado correctamente.")

# Extraer características
resultado = syn_flood_features(str(archivo))

print("\nResultados del análisis WAN:")
print(resultado.to_string(index=False))

# Verificar resultados
assert len(resultado) == 3, "Se esperaban tres ventanas."

assert resultado["syn_per_s"].tolist() == [1, 3, 0], (
    "El conteo de paquetes SYN no es correcto."
)

assert resultado["half_open_conns"].tolist() == [0, 3, 0], (
    "El conteo estimado de conexiones pendientes no es correcto."
)

print("\nPRUEBA SUPERADA: el extractor WAN funciona correctamente.")