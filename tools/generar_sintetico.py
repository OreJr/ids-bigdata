#!/usr/bin/env python3
"""
Genera flujos de red SINTÉTICOS con la forma de CIC-IDS2017 (columnas de staging.flujos).
Sirve para probar el esquema SQL, los triggers y el rendimiento antes de descargar el dataset real.

Mezcla tráfico normal (BENIGN) con ataques de patrón conocido:
  - PortScan, SSH-Patator, FTP-Patator, DoS Hulk  -> las reglas los detectan
  - DDoS (varias IP, bajo umbral por IP), Web Attack, Bot  -> las reglas NO los detectan (falsos negativos)
  - Un host de monitoreo legítimo que se parece a un escaneo  -> falso positivo
  - Filas inválidas a propósito (puerto 70000, duración negativa, IP rota, etiqueta desconocida, fecha nula)

Uso:  python generar_sintetico.py --dia 2017-07-05 --filas 1000000 --salida flujos_20170705.csv
"""
import argparse, csv, random
from datetime import datetime, timedelta

COLUMNAS = ["flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "ts", "duration_us",
            "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes", "bytes_s", "pkts_s", "syn", "rst", "psh", "ack", "etiqueta"]
ATACANTE = "172.16.0.1"
VICTIMA = "192.168.10.50"


def fila(ts, src, sport, dst, dport, etiqueta, proto=6, pkts=None, nbytes=None):
    f = pkts if pkts is not None else random.randint(1, 30)
    b = pkts and pkts or random.randint(1, 30)
    fb = nbytes if nbytes is not None else f * random.randint(40, 1400)
    bb = b * random.randint(40, 1400)
    dur = random.randint(100, 5_000_000)
    return [f"{dst}-{src}-{dport}-{sport}-{proto}", src, sport, dst, dport, proto, ts.strftime("%Y-%m-%d %H:%M:%S"),
            dur, f, b, fb, bb, round((fb + bb) / (dur / 1e6), 2), round((f + b) / (dur / 1e6), 2),
            random.randint(0, 2), random.randint(0, 1), random.randint(0, 3), random.randint(0, 5), etiqueta]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dia", default="2017-07-05")
    ap.add_argument("--filas", type=int, default=1_000_000, help="filas de tráfico normal")
    ap.add_argument("--salida", default="flujos.csv")
    ap.add_argument("--semilla", type=int, default=7)
    a = ap.parse_args()
    random.seed(a.semilla)
    base = datetime.strptime(a.dia, "%Y-%m-%d")
    internos = [f"192.168.10.{i}" for i in range(5, 60)]
    externos = [f"{random.randint(11, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}" for _ in range(40)]
    puertos = [80] * 30 + [443] * 40 + [53] * 15 + [8080, 3389, 445, 25, 110, 143, 993, 123]
    n = 0

    with open(a.salida, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(COLUMNAS)

        # 1) Tráfico normal repartido en el día
        for _ in range(a.filas):
            ts = base + timedelta(seconds=random.randint(0, 86399))
            src = random.choice(internos)
            dst = random.choice(externos) if random.random() < 0.8 else random.choice(internos)
            w.writerow(fila(ts, src, random.randint(1024, 65535), dst, random.choice(puertos), "BENIGN"))
            n += 1
        # SSH/FTP legítimos esporádicos
        for _ in range(a.filas // 2000):
            ts = base + timedelta(seconds=random.randint(0, 86399))
            w.writerow(fila(ts, random.choice(internos), random.randint(1024, 65535), VICTIMA, random.choice([21, 22]), "BENIGN"))
            n += 1

        # 2) Falso positivo: herramienta de monitoreo legítima que consulta ~70 puertos en un minuto
        t0 = base + timedelta(hours=10, minutes=15)
        for p in range(1, 71):
            w.writerow(fila(t0 + timedelta(seconds=p % 60), "192.168.10.8", random.randint(1024, 65535), "192.168.10.100", p, "BENIGN", pkts=2))
            n += 1

        # 3) Ataques detectables
        def rafaga(inicio_h, inicio_m, minutos, por_min, etiqueta, dport=None, src=ATACANTE, puerto_variable=False):
            nonlocal n
            for m in range(minutos):
                t = base + timedelta(hours=inicio_h, minutes=inicio_m + m)
                for k in range(por_min):
                    dp = (k + 1 + m * por_min) % 65535 if puerto_variable else dport
                    w.writerow(fila(t + timedelta(seconds=random.randint(0, 59)), src, random.randint(1024, 65535), VICTIMA,
                                    dp, etiqueta, pkts=random.randint(1, 3)))
                    n += 1
        rafaga(9, 20, 3, 800, "PortScan", puerto_variable=True)
        rafaga(9, 50, 5, 400, "SSH-Patator", dport=22)
        rafaga(10, 40, 5, 300, "FTP-Patator", dport=21)
        rafaga(14, 0, 4, 600, "DoS Hulk", dport=80)

        # 4) Ataques que las reglas no ven (por debajo de umbral por IP)
        for i, src in enumerate(["172.16.0.11", "172.16.0.12", "172.16.0.13", "172.16.0.14"]):
            rafaga(15, 10, 4, 150, "DDoS", dport=80, src=src)
        rafaga(11, 30, 6, 20, "Web Attack - Brute Force", dport=80, src="172.16.0.1")
        rafaga(16, 0, 8, 6, "Bot", dport=8080, src="192.168.10.17")

        # 5) Filas inválidas a propósito
        t = base + timedelta(hours=12)
        malas = [
            fila(t, "192.168.10.9", 50000, "8.8.8.8", 70000, "BENIGN"),               # puerto fuera de rango
            fila(t, "192.168.10.9", 50000, "8.8.8.8", 443, "BENIGN"),                 # duración negativa (abajo)
            fila(t, "abc.def", 50000, "8.8.8.8", 443, "BENIGN"),                      # IP rota
            fila(t, "192.168.10.9", 50000, "8.8.8.8", 443, "Ataque Inventado"),       # etiqueta desconocida
            fila(t, "192.168.10.9", 50000, "8.8.8.8", 443, "BENIGN"),                 # fecha nula (abajo)
        ]
        malas[1][7] = -500
        malas[4][6] = ""
        for m in malas:
            w.writerow(m)
            n += 1
    print(f"{n} filas escritas en {a.salida}")


if __name__ == "__main__":
    main()
