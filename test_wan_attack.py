from scapy.all import Ether, IP, TCP, wrpcap

paquetes = []

servidor = "192.168.1.10"
cliente = "192.168.1.20"

# Primera ventana: tráfico normal
normal1 = (
    Ether(
    src="02:11:22:33:44:55",
    dst="02:aa:bb:cc:dd:ee"
    )
    / IP(src=cliente, dst=servidor)
    / TCP(sport=50000, dport=80, flags="A")
)

normal1.time = 1000.0
paquetes.append(normal1)

# Segunda ventana: ráfaga de 150 paquetes SYN
for i in range(150):

    paquete = (
        Ether(
    src="02:11:22:33:44:55",
    dst="02:aa:bb:cc:dd:ee"
        )
        / IP(
            src=f"10.0.{i // 250}.{(i % 250) + 1}",
            dst=servidor
        )
        / TCP(
            sport=20000 + i,
            dport=80,
            flags="S"
        )
    )

    paquete.time = 1001.1 + (i * 0.004)

    paquetes.append(paquete)

# Tercera ventana: tráfico normal
normal2 = (
    Ether(
    src="02:11:22:33:44:55",
    dst="02:aa:bb:cc:dd:ee"
    )
    / IP(src=cliente, dst=servidor)
    / TCP(sport=50000, dport=80, flags="A")
)

normal2.time = 1002.2
paquetes.append(normal2)

# Guardar PCAP
wrpcap(
    "prueba_ataque_wan.pcap",
    paquetes
)

print("PCAP WAN generado correctamente.")
print("Total de paquetes:", len(paquetes))
print("Paquetes SYN:", 150)