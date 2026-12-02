"""
CARGA · Silver -> PostgreSQL (staging.flujos) y, opcionalmente, ejecuta el procedimiento de carga.

Uso:  python 04_cargar_postgres.py --dia 2017-07-05 [--llamar-procedimiento] [--reemplazar]

  --llamar-procedimiento   ejecuta CALL core.sp_cargar_dia(dia) al terminar (requiere psycopg2)
  --reemplazar             recarga un día que ya existe en core (p_reemplazar => true)

Si el día ya está cargado y no se pasa --reemplazar, se detiene al principio sin copiar nada.
Si el procedimiento rechaza la carga, retira de staging las filas que acaba de copiar.
"""
import argparse
import sys
from pyspark.sql import functions as F
from comun import PG, ruta, jdbc_url, crear_spark

COLUMNAS = ["flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "ts", "duration_us", "fwd_pkts",
            "bwd_pkts", "fwd_bytes", "bwd_bytes", "bytes_s", "pkts_s", "syn", "rst", "psh", "ack", "etiqueta"]


def conexion():
    import psycopg2
    c = psycopg2.connect(host=PG["host"], port=PG["port"], dbname=PG["db"], user=PG["user"], password=PG["password"])
    c.autocommit = True      # CALL con COMMIT interno exige no estar dentro de una transacción abierta
    return c


def limpiar_staging(dia) -> int:
    """Borra de staging las filas de ese día (de una carga anterior interrumpida o rechazada)."""
    c = conexion()          # en psycopg2, "with conexion()" no cierra la conexión: se cierra a mano
    try:
        with c.cursor() as cur:
            cur.execute("DELETE FROM staging.flujos WHERE ts >= %s::date AND ts < %s::date + 1", (dia, dia))
            return cur.rowcount
    finally:
        c.close()


def dia_cargado(dia) -> bool:
    """¿Hay ya flujos de ese día en core.flujos? (solo lee la partición del día)"""
    c = conexion()
    try:
        with c.cursor() as cur:
            cur.execute("SELECT EXISTS (SELECT 1 FROM core.flujos WHERE ts >= %s::date AND ts < %s::date + 1)",
                        (dia, dia))
            return cur.fetchone()[0]
    finally:
        c.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dia", required=True)
    ap.add_argument("--llamar-procedimiento", action="store_true")
    ap.add_argument("--reemplazar", action="store_true")
    a = ap.parse_args()

    # Comprobación previa: si el día ya está cargado y no se pidió --reemplazar, el procedimiento lo
    # rechazaría al final. Se avisa ANTES de arrancar Spark y de copiar nada a staging.
    if a.llamar_procedimiento and not a.reemplazar:
        try:
            if dia_cargado(a.dia):
                print(f"[carga] el día {a.dia} ya está cargado en core.flujos; no se copia nada.\n"
                      f"[carga] para cargarlo de nuevo, añade --reemplazar (borra el día y lo recarga).")
                sobrantes = limpiar_staging(a.dia)          # restos de un intento anterior
                if sobrantes:
                    print(f"[carga] filas sobrantes de {a.dia} retiradas de staging: {sobrantes:,}")
                sys.exit(1)
        except ImportError:
            sys.exit("[carga] falta psycopg2 para llamar al procedimiento: pip install psycopg2-binary")

    # Si el día ya estaba en staging (carga interrumpida), se limpia para no duplicar
    try:
        print(f"[carga] filas previas de {a.dia} borradas de staging: {limpiar_staging(a.dia):,}")
    except ImportError:
        print("[carga] aviso: psycopg2 no está instalado; no se limpia staging (pip install psycopg2-binary)")

    spark = crear_spark("ids-carga")
    df = (spark.read.parquet(ruta("silver", "flujos")).filter(F.col("dia") == F.lit(a.dia).cast("date"))
          .select(*COLUMNAS))
    n = df.count()
    if n == 0:
        # Sin datos en Silver no se llama al procedimiento: con --reemplazar borraría el día y no cargaría nada
        spark.stop()
        sys.exit(f"[carga] no hay filas del día {a.dia} en Silver (¿se ejecutaron 01_bronze y 02_silver con ese "
                 f"CSV?); no se copia nada ni se llama al procedimiento")
    print(f"[carga] {n:,} filas del día {a.dia} a staging.flujos")

    (df.repartition(4).write.format("jdbc")
       .option("url", jdbc_url()).option("dbtable", "staging.flujos")
       .option("user", PG["user"]).option("password", PG["password"])
       .option("driver", "org.postgresql.Driver").option("batchsize", "20000")
       .mode("append").save())
    print("[carga] listo")
    spark.stop()

    if a.llamar_procedimiento:
        # Importante: no usar "with conexion()": desde psycopg2 2.9, "with" abre una transacción aunque haya
        # autocommit, y un CALL cuyo cuerpo hace COMMIT falla con "invalid transaction termination".
        import psycopg2
        c = conexion()
        try:
            cur = c.cursor()
            cur.execute("CALL core.sp_cargar_dia(%s, %s)", (a.dia, a.reemplazar))
            for aviso in c.notices:
                print("[postgres]", aviso.strip())
        except psycopg2.Error as e:
            # El procedimiento no cargó el día: no se dejan en staging las filas recién copiadas
            print(f"[carga] el procedimiento rechazó la carga: {e.diag.message_primary or e}")
            print(f"[carga] filas de {a.dia} retiradas de staging: {limpiar_staging(a.dia):,}")
            sys.exit(1)
        finally:
            c.close()

if __name__ == "__main__":
    main()
