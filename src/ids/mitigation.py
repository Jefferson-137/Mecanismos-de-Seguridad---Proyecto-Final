"""Mitigación. Por defecto DRY-RUN: solo muestra qué comando aplicaría.
En tu laboratorio (servidor víctima aislado) puedes poner dry_run=False."""
import subprocess


class Mitigator:
    def apply(self, alert): raise NotImplementedError


class WanMitigator(Mitigator):
    def __init__(self, dry_run=True): self.dry_run = dry_run

    def apply(self, alert):
        cmds = [
            ["iptables", "-A", "INPUT", "-p", "tcp", "--syn", "-m", "limit",
             "--limit", "50/s", "--limit-burst", "100", "-j", "ACCEPT"],
            ["iptables", "-A", "INPUT", "-p", "tcp", "--syn", "-j", "DROP"],
        ]
        return self._run(cmds)

    def _run(self, cmds):
        out = []
        for c in cmds:
            out.append(" ".join(c))
            if not self.dry_run:
                subprocess.run(c, check=True)
        return out


class WlanMitigator(Mitigator):
    """En WLAN no se puede 'bloquear' una trama falsificada: se alerta, se registra
    la MAC sospechosa y se recomienda activar PMF/802.11w en el AP."""
    def apply(self, alert):
        return [f"ALERTA WLAN: posible deauth desde {alert.source}. "
                f"Acción recomendada: activar PMF (802.11w) en el AP y registrar la MAC."]
