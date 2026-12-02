#!/usr/bin/env python3
"""
Convierte el CSV de generar_sintetico.py al FORMATO CRUDO de CIC-IDS2017 (versión "TrafficLabelling"),
con los defectos típicos del dataset real, para poner a prueba la capa Silver de Spark:

  - nombres de columna con espacios al inicio (" Source IP") y símbolos ("Flow Bytes/s")
  - una columna repetida (" Fwd Header Length" aparece dos veces)
  - fechas "M/d/yyyy H:mm" (sin segundos)
  - valores "Infinity" y "NaN" en Flow Bytes/s y Flow Packets/s
  - etiquetas de ataques web con un carácter roto (el guion largo mal decodificado)
  - filas duplicadas
  - decenas de columnas extra que el proyecto no usa

IMPORTANTE: los nombres de columna siguen la documentación de CIC-IDS2017 y no se han verificado con los CSV
originales; si difieren, hay que ajustar el diccionario ALIAS de spark/02_silver.py.

Uso: python a_formato_cic.py --entrada flujos.csv --salida data/raw/Wednesday-WorkingHours.pcap_ISCX.csv
"""
import argparse, csv, random
from datetime import datetime

ENCABEZADO = [
    "Flow ID", " Source IP", " Source Port", " Destination IP", " Destination Port", " Protocol", " Timestamp",
    " Flow Duration", " Total Fwd Packets", " Total Backward Packets", "Total Length of Fwd Packets",
    " Total Length of Bwd Packets", " Fwd Packet Length Max", " Fwd Packet Length Min", " Fwd Packet Length Mean",
    " Bwd Packet Length Max", " Bwd Packet Length Min", "Flow Bytes/s", " Flow Packets/s", " Flow IAT Mean",
    " Flow IAT Std", " Fwd IAT Total", " Fwd Header Length", " Bwd Header Length", " Min Packet Length",
    " Max Packet Length", " Packet Length Mean", " FIN Flag Count", " SYN Flag Count", " RST Flag Count",
    " PSH Flag Count", " ACK Flag Count", " URG Flag Count", " Down/Up Ratio", " Average Packet Size",
    " Fwd Header Length", " Active Mean", " Idle Mean", " Label",
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--entrada", required=True)
    ap.add_argument("--salida", required=True)
    ap.add_argument("--semilla", type=int, default=3)
    a = ap.parse_args()
    random.seed(a.semilla)
    n = 0
    with open(a.entrada, newline="") as fin, open(a.salida, "w", newline="", encoding="utf-8") as fout:
        r = csv.DictReader(fin)
        w = csv.writer(fout)
        w.writerow(ENCABEZADO)
        for i, f in enumerate(r):
            ts = f["ts"]
            if ts:
                d = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
                ts = f"{d.month}/{d.day}/{d.year} {d.hour}:{d.minute:02d}"
            bps, pps = f["bytes_s"], f["pkts_s"]
            if i % 400 == 0:
                bps, pps = "Infinity", "NaN"
            etq = f["etiqueta"].replace("Web Attack - ", "Web Attack \ufffd ")
            fila = [
                f["flow_id"], f["src_ip"], f["src_port"], f["dst_ip"], f["dst_port"], f["protocol"], ts,
                f["duration_us"], f["fwd_pkts"], f["bwd_pkts"], f["fwd_bytes"], f["bwd_bytes"],
                random.randint(0, 1500), random.randint(0, 60), round(random.random() * 800, 2),
                random.randint(0, 1500), random.randint(0, 60), bps, pps, round(random.random() * 1e6, 2),
                round(random.random() * 1e6, 2), random.randint(0, 100000), random.randint(20, 400),
                random.randint(20, 400), random.randint(0, 60), random.randint(60, 1500),
                round(random.random() * 800, 2), 0, f["syn"], f["rst"], f["psh"], f["ack"], 0,
                random.randint(0, 3), round(random.random() * 900, 2), random.randint(20, 400),
                round(random.random() * 1e5, 2), round(random.random() * 1e7, 2), etq,
            ]
            w.writerow(fila)
            n += 1
            if i % 1000 == 7:          # duplicado exacto
                w.writerow(fila)
                n += 1
    print(f"{n} filas escritas en {a.salida}")


if __name__ == "__main__":
    main()
