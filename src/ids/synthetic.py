"""Generador de datos SINTÉTICOS a nivel de características (ventanas de 1 s).

No genera tráfico real ni paquetes de ataque: produce filas de estadísticas
con distribuciones plausibles para poder probar el pipeline. Para la entrega
final se reemplaza por características extraídas de capturas .pcap reales
(ver features.py) o de datasets públicos (AWID, CIC-IDS2017).
"""
import numpy as np
import pandas as pd

WLAN_FEATURES = ["deauth_per_s", "mean_interframe_ms", "rssi_mean", "rssi_std", "unique_dst_macs"]
WAN_FEATURES = ["syn_per_s", "syn_synack_ratio", "unique_src_ips", "mean_pkt_size", "half_open_conns"]


def make_wlan(n=4000, attack_ratio=0.3, seed=42):
    rng = np.random.default_rng(seed)
    y = (rng.random(n) < attack_ratio).astype(int)
    rows = []
    for label in y:
        if label == 0:   # tráfico normal: pocas tramas deauth, RSSI estable
            if rng.random() < 0.06:   # reconexiones masivas legítimas (roaming, reinicio de AP)
                rows.append([rng.poisson(5), abs(rng.normal(50, 25)), rng.normal(-55, 6),
                             abs(rng.normal(3, 1.5)), rng.integers(1, 6)])
            else:
                rows.append([rng.poisson(0.3), rng.normal(120, 40), rng.normal(-55, 6),
                             abs(rng.normal(2, 1)), rng.integers(1, 4)])
        else:            # deauth: 25% de baja intensidad (difíciles), el resto ráfagas fuertes
            if rng.random() < 0.25:
                rows.append([rng.poisson(4), abs(rng.normal(60, 25)), rng.normal(-52, 8),
                             abs(rng.normal(3, 1.5)), rng.integers(1, 5)])
            else:
                rows.append([rng.poisson(35) + rng.integers(0, 15), abs(rng.normal(12, 8)),
                             rng.normal(-48, 10), abs(rng.normal(5, 2.5)), rng.integers(1, 12)])
    df = pd.DataFrame(rows, columns=WLAN_FEATURES)
    df["label"] = y
    return df


def make_wan(n=4000, attack_ratio=0.3, seed=7):
    rng = np.random.default_rng(seed)
    y = (rng.random(n) < attack_ratio).astype(int)
    rows = []
    for label in y:
        if label == 0:   # tráfico legítimo (incluye picos de carga "flash crowd" ocasionales)
            burst = rng.random() < 0.12
            syn = rng.poisson(120 if burst else 25)
            rows.append([
                syn, rng.normal(1.05, 0.08), rng.integers(5, 60 if burst else 25),
                rng.normal(520, 150), rng.poisson(6)])
        else:            # SYN flood: 20% de baja tasa (difíciles), el resto volumétrico
            if rng.random() < 0.20:
                rows.append([rng.poisson(110), rng.normal(2.2, 0.8), rng.integers(30, 120),
                             rng.normal(150, 60), rng.poisson(60)])
            else:
                rows.append([rng.poisson(900), rng.normal(4.5, 1.8), rng.integers(80, 700),
                             rng.normal(60, 10), rng.poisson(450)])
    df = pd.DataFrame(rows, columns=WAN_FEATURES)
    df["label"] = y
    return df
