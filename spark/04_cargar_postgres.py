"""
CARGA · Silver -> PostgreSQL (staging.flujos) y, opcionalmente, ejecuta el procedimiento de carga.

Uso:  python 04_cargar_postgres.py --dia 2017-07-05 [--llamar-procedimiento] [--reemplazar]

  --llamar-procedimiento   ejecuta CALL core.sp_cargar_dia(dia) al terminar (requiere psycopg2)
  --reemplazar             recarga un día que ya existe en core (p_reemplazar => true)
"""
import argparse
from pyspark.sql import functions as F
from comun import PG, ruta, jdbc_url, crear_spark

COLUMNAS = ["flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "ts", "duration_us", "fwd_pkts",
            "bwd_pkts", "fwd_bytes", "bwd_bytes", "bytes_s", "pkts_s", "syn", "rst", "psh", "ack", "etiqueta"]


def conexion():
    import psycopg2
    c = psycopg2.connect(host=PG["host"], port=PG["port"], dbname=PG["db"], user=PG["user"], password=PG["password"])
    c.autocommit = True      # CALL con COMMIT interno exige no estar dentro de una transacción abierta
    return c


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dia", required=True)
    ap.add_argument("--llamar-procedimiento", action="store_true")
    ap.add_argument("--reemplazar", action="store_true")
    a = ap.parse_args()

    # Si el día ya estaba en staging (carga interrumpida), se limpia para no duplicar
    try:
        with conexion() as c, c.cursor() as cur:
            cur.execute("DELETE FROM staging.flujos WHERE ts >= %s::date AND ts < %s::date + 1", (a.dia, a.dia))
            print(f"[carga] filas previas de {a.dia} borradas de staging: {cur.rowcount:,}")
    except ImportError:
        print("[carga] aviso: psycopg2 no está instalado; no se limpia staging (pip install psycopg2-binary)")

    spark = crear_spark("ids-carga")
    df = (spark.read.parquet(ruta("silver", "flujos")).filter(F.col("dia") == F.lit(a.dia).cast("date"))
          .select(*COLUMNAS))
    n = df.count()
    print(f"[carga] {n:,} filas del día {a.dia} a staging.flujos")

    (df.repartition(4).write.format("jdbc")
       .option("url", jdbc_url()).option("dbtable", "staging.flujos")
       .option("user", PG["user"]).option("password", PG["password"])
       .option("driver", "org.postgresql.Driver").option("batchsize", "20000")
       .mode("append").save())
    print("[carga] listo")
    spark.stop()

    if a.llamar_procedimiento:
        # OJO: no usar "with conexion()": desde psycopg2 2.9, "with" abre una transacción aunque haya
        # autocommit, y un CALL cuyo cuerpo hace COMMIT falla con "invalid transaction termination".
        c = conexion()
        try:
            cur = c.cursor()
            cur.execute("CALL core.sp_cargar_dia(%s, %s)", (a.dia, a.reemplazar))
            for aviso in c.notices:
                print("[postgres]", aviso.strip())
        finally:
            c.close()

if __name__ == "__main__":
    main()
