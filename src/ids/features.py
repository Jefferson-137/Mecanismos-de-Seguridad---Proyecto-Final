"""Extractores de características desde .pcap (para usar con TUS capturas de laboratorio)."""
import pandas as pd


def syn_flood_features(pcap_path: str, win: float = 1.0) -> pd.DataFrame:
    from scapy.all import PcapReader, TCP, IP
    wins = {}
    t0 = None
    for p in PcapReader(pcap_path):
        if not (p.haslayer(IP) and p.haslayer(TCP)):
            continue
        t = float(p.time)
        t0 = t if t0 is None else t0
        w = int((t - t0) // win)
        r = wins.setdefault(w, {"syn": 0, "synack": 0, "ips": set(), "size": []})
        flags = int(p[TCP].flags)
        if flags & 0x02 and not flags & 0x10:
            r["syn"] += 1
            r["ips"].add(p[IP].src)
        elif flags & 0x12 == 0x12:
            r["synack"] += 1
        r["size"].append(len(p))
    rows = []
    for w, r in sorted(wins.items()):
        rows.append({
            "syn_per_s": r["syn"] / win,
            "syn_synack_ratio": r["syn"] / max(r["synack"], 1),
            "unique_src_ips": len(r["ips"]),
            "mean_pkt_size": sum(r["size"]) / max(len(r["size"]), 1),
            "half_open_conns": max(r["syn"] - r["synack"], 0),
        })
    return pd.DataFrame(rows)


def deauth_features(pcap_path: str, win: float = 1.0) -> pd.DataFrame:
    """
    Extrae características WLAN de una captura PCAP.

    Analiza ventanas temporales de tráfico 802.11,
    incluyendo períodos sin tramas de desautenticación.

    Características:
    - deauth_per_s
    - mean_interframe_ms
    - rssi_mean
    - rssi_std
    - unique_dst_macs
    """

    import numpy as np
    from scapy.all import PcapReader, Dot11, Dot11Deauth

    if win <= 0:
        raise ValueError("La duración de la ventana debe ser positiva.")

    columns = [
        "deauth_per_s",
        "mean_interframe_ms",
        "rssi_mean",
        "rssi_std",
        "unique_dst_macs"
    ]

    windows = {}
    t0 = None
    last_window = -1

    with PcapReader(pcap_path) as packets:
        for packet in packets:

            # Procesar solamente tráfico inalámbrico 802.11
            if not packet.haslayer(Dot11):
                continue

            timestamp = float(packet.time)

            if t0 is None:
                t0 = timestamp

            window_id = int((timestamp - t0) // win)

            if window_id < 0:
                continue

            last_window = max(last_window, window_id)

            # Crear una ventana aunque no contenga ataques
            if window_id not in windows:
                windows[window_id] = {
                    "timestamps": [],
                    "rssi": [],
                    "destinations": set()
                }

            # Registrar únicamente eventos de desautenticación
            if packet.haslayer(Dot11Deauth):

                row = windows[window_id]

                row["timestamps"].append(timestamp)

                destination = packet[Dot11].addr1

                if destination:
                    row["destinations"].add(destination)

                signal = getattr(packet, "dBm_AntSignal", None)

                if signal is not None:
                    try:
                        row["rssi"].append(float(signal))
                    except (TypeError, ValueError):
                        pass

    results = []

    # Incluir también ventanas sin desautenticaciones
    for window_id in range(last_window + 1):

        row = windows.get(window_id)

        if row is None:
            row = {
                "timestamps": [],
                "rssi": [],
                "destinations": set()
            }

        timestamps = row["timestamps"]
        rssi_values = row["rssi"]

        deauth_count = len(timestamps)

        if deauth_count > 1:
            intervals = np.diff(timestamps) * 1000
            mean_interval = float(np.mean(intervals))
        else:
            mean_interval = win * 1000

        if rssi_values:
            rssi_mean = float(np.mean(rssi_values))
            rssi_std = float(np.std(rssi_values))
        else:
            rssi_mean = -60.0
            rssi_std = 0.0

        results.append({
            "deauth_per_s": deauth_count / win,
            "mean_interframe_ms": mean_interval,
            "rssi_mean": rssi_mean,
            "rssi_std": rssi_std,
            "unique_dst_macs": len(row["destinations"])
        })

    return pd.DataFrame(results, columns=columns)