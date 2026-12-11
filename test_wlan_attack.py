from scapy.all import (
    RadioTap,
    Dot11,
    Dot11Beacon,
    Dot11Deauth,
    wrpcap
)

paquetes = []

ap_mac = "02:11:22:33:44:55"
cliente_mac = "02:aa:bb:cc:dd:ee"

# Primera ventana: tráfico normal
normal1 = (
    RadioTap()
    / Dot11(
        type=0,
        subtype=8,
        addr1="ff:ff:ff:ff:ff:ff",
        addr2=ap_mac,
        addr3=ap_mac
    )
    / Dot11Beacon()
)

normal1.time = 1000.0
paquetes.append(normal1)

# Segunda ventana: 15 desautenticaciones
for i in range(15):

    paquete = (
        RadioTap()
        / Dot11(
            type=0,
            subtype=12,
            addr1=cliente_mac,
            addr2=ap_mac,
            addr3=ap_mac
        )
        / Dot11Deauth(reason=7)
    )

    paquete.time = 1001.1 + (i * 0.03)

    paquetes.append(paquete)

# Tercera ventana: tráfico normal
normal2 = (
    RadioTap()
    / Dot11(
        type=0,
        subtype=8,
        addr1="ff:ff:ff:ff:ff:ff",
        addr2=ap_mac,
        addr3=ap_mac
    )
    / Dot11Beacon()
)

normal2.time = 1002.2
paquetes.append(normal2)

# Guardar captura sintética
wrpcap(
    "prueba_ataque_wlan.pcap",
    paquetes
)

print("PCAP de prueba generado correctamente.")
print("Total de paquetes:", len(paquetes))
print("Tramas de desautenticación:", 15)