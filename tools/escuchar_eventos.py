"""
Escucha los canales de eventos de PostgreSQL (LISTEN) y muestra cada aviso.

Sirve para probar los triggers de 04_eventos.sql y es el prototipo del
microservicio notificador (que, en vez de imprimir, reenvía cada aviso por WebSocket).

Claves para que NOTIFY llegue (causas típicas de que no llegue ningún aviso):
  1. La conexión debe estar en AUTOCOMMIT. Con psycopg2, por defecto cada
     sentencia abre una transacción; un LISTEN dentro de una transacción sin
     COMMIT NO queda registrado, y el listener nunca recibe nada.
  2. El listener tiene que estar escuchando ANTES de que la otra transacción
     haga COMMIT: los avisos no se guardan para quien se conecta después.
  3. Hay que esperar con select() sobre el socket y luego llamar a poll().

Uso (dentro del contenedor spark, que llega a postgres por la red de Docker):
  docker compose exec -T spark python - --segundos 30 < tools/escuchar_eventos.py
"""
import argparse
import json
import os
import select
import time

import psycopg2
import psycopg2.extensions

CANALES = ("alertas_nuevas", "bloqueos")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--segundos", type=float, default=60, help="tiempo de escucha")
    args = ap.parse_args()

    conn = psycopg2.connect(
        host=os.getenv("PG_HOST", "localhost"), port=5432,
        dbname="ids", user=os.getenv("PG_USER", "ids"), password=os.getenv("PG_PASS", "ids_pass"),
    )
    conn.set_isolation_level(psycopg2.extensions.ISOLATION_LEVEL_AUTOCOMMIT)  # clave nº 1
    cur = conn.cursor()
    for canal in CANALES:
        cur.execute(f"LISTEN {canal};")
    print(f"[escucha] canales {', '.join(CANALES)} durante {args.segundos:.0f} s", flush=True)

    fin = time.time() + args.segundos
    recibidos = 0
    while time.time() < fin:
        if select.select([conn], [], [], min(1.0, max(0.0, fin - time.time()))) == ([], [], []):
            continue
        conn.poll()
        while conn.notifies:
            n = conn.notifies.pop(0)
            recibidos += 1
            datos = json.loads(n.payload)
            print(f"[{n.channel}] {json.dumps(datos, ensure_ascii=False)}", flush=True)
    print(f"[escucha] fin: {recibidos} avisos recibidos", flush=True)
    conn.close()


if __name__ == "__main__":
    main()
