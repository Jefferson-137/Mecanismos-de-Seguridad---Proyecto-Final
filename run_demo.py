"""Demo en consola:  python run_demo.py
1) Genera datos  2) Entrena  3) Compara con detector tipo firma  4) Simula flujo en vivo + mitigación
"""
import sys, time
sys.path.insert(0, "src")
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from ids import synthetic as syn
from ids.detector import RandomForestDetector, LogisticDetector, ThresholdDetector, Alert
from ids.mitigation import WanMitigator, WlanMitigator
from ids.evaluate import compare

pd.set_option("display.width", 200)

SCENARIOS = {
    "WAN - SYN flood": dict(make=syn.make_wan, cols=syn.WAN_FEATURES, thr=("syn_per_s", 100),
                            mit=WanMitigator(), kind="syn_flood", src="203.0.113.x (múltiples IPs)"),
    "WLAN - Deauth": dict(make=syn.make_wlan, cols=syn.WLAN_FEATURES, thr=("deauth_per_s", 10),
                          mit=WlanMitigator(), kind="deauth", src="AA:BB:CC:DD:EE:FF"),
}

for title, sc in SCENARIOS.items():
    print(f"\n{'='*70}\n{title}\n{'='*70}")
    df = sc["make"]()
    X, y = df[sc["cols"]], df["label"]
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, stratify=y, random_state=1)

    dets = [RandomForestDetector().train(Xtr, ytr), LogisticDetector().train(Xtr, ytr),
            ThresholdDetector(*sc["thr"])]
    print(compare(dets, Xte, yte).to_string(index=False))

    rf = dets[0]
    print("\nSimulación en vivo (10 ventanas de 1 s):")
    sample = Xte.sample(10, random_state=3)
    for i, (_, row) in enumerate(sample.iterrows()):
        p = rf.predict_proba(row.to_frame().T)[0]
        if p >= 0.5:
            a = Alert(sc["kind"], time.time(), sc["src"], float(p))
            print(f"  t={i:02d}s  ⚠ ALERTA {a.type} (score={p:.2f})")
            for line in sc["mit"].apply(a):
                print(f"          -> {line}")
        else:
            print(f"  t={i:02d}s  ok (score={p:.2f})")
