"""
SILVER · datos limpios y tipados.
Lee Bronze (todo texto) y produce una tabla con el MISMO esquema que staging.flujos de PostgreSQL:
  1. normaliza los nombres de columna y los traduce con el diccionario ALIAS
  2. convierte tipos (un valor inválido se vuelve NULL, no aborta el trabajo)
  3. convierte "Infinity" y "NaN" en NULL
  4. interpreta fechas en varios formatos
  5. normaliza las etiquetas (caracteres rotos -> guion)
  6. elimina filas duplicadas exactas
  7. aparta a CUARENTENA las filas sin fecha o sin IP (no se pueden ubicar en ningún día)
Las validaciones de negocio (puertos fuera de rango, etiquetas desconocidas...) las hace PostgreSQL al cargar:
así el procedimiento sp_cargar_dia también queda demostrado.

Uso:  python 02_silver.py
"""
import re
from pyspark.sql import functions as F
from comun import ruta, crear_spark

# Nombre normalizado (minúsculas, guiones bajos) -> posibles nombres en el CSV original.
# Los de CIC-IDS2017 siguen su documentación y los de CSE-CIC-IDS2018 (src_ip, tot_fwd_pkts...) no se han verificado
# con los CSV originales.
ALIAS = {
    "flow_id":     ["flow_id"],
    "src_ip":      ["source_ip", "src_ip"],
    "src_port":    ["source_port", "src_port"],
    "dst_ip":      ["destination_ip", "dst_ip"],
    "dst_port":    ["destination_port", "dst_port"],
    "protocol":    ["protocol"],
    "ts":          ["timestamp"],
    "duration_us": ["flow_duration"],
    "fwd_pkts":    ["total_fwd_packets", "tot_fwd_pkts"],
    "bwd_pkts":    ["total_backward_packets", "tot_bwd_pkts"],
    "fwd_bytes":   ["total_length_of_fwd_packets", "totlen_fwd_pkts"],
    "bwd_bytes":   ["total_length_of_bwd_packets", "totlen_bwd_pkts"],
    "bytes_s":     ["flow_bytes_s", "flow_byts_s"],
    "pkts_s":      ["flow_packets_s", "flow_pkts_s"],
    "syn":         ["syn_flag_count", "syn_flag_cnt"],
    "rst":         ["rst_flag_count", "rst_flag_cnt"],
    "psh":         ["psh_flag_count", "psh_flag_cnt"],
    "ack":         ["ack_flag_count", "ack_flag_cnt"],
    "etiqueta":    ["label"],
}
OBLIGATORIAS = ["src_ip", "dst_ip", "dst_port", "ts", "etiqueta"]
TIPOS = {  # destino -> tipo
    "src_port": "int", "dst_port": "int", "protocol": "int", "duration_us": "bigint",
    "fwd_pkts": "int", "bwd_pkts": "int", "fwd_bytes": "bigint", "bwd_bytes": "bigint",
    "bytes_s": "double", "pkts_s": "double", "syn": "int", "rst": "int", "psh": "int", "ack": "int",
}
ORDEN = ["flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "ts", "duration_us", "fwd_pkts",
         "bwd_pkts", "fwd_bytes", "bwd_bytes", "bytes_s", "pkts_s", "syn", "rst", "psh", "ack", "etiqueta"]
FORMATOS_FECHA = ["M/d/yyyy H:mm", "M/d/yyyy H:mm:ss", "yyyy-MM-dd HH:mm:ss", "dd/MM/yyyy HH:mm:ss"]


def normalizar(n):
    return re.sub(r"[^a-z0-9]+", "_", n.strip().lower()).strip("_")


def main():
    spark = crear_spark("ids-silver")
    bronce = spark.read.parquet(ruta("bronze", "flujos"))
    n_bronce = bronce.count()

    # 1) Traducir nombres
    disponibles = {normalizar(c): c for c in bronce.columns}
    cols, faltan = {}, []
    for destino, alias in ALIAS.items():
        origen = next((disponibles[a] for a in alias if a in disponibles), None)
        if origen is None:
            faltan.append(destino)
        else:
            cols[destino] = origen
    obligatorias_faltan = [c for c in faltan if c in OBLIGATORIAS]
    if obligatorias_faltan:
        raise SystemExit(f"Faltan columnas obligatorias {obligatorias_faltan}. "
                         f"Columnas disponibles: {sorted(disponibles)[:40]} ... Ajusta ALIAS en 02_silver.py")
    if faltan:
        print(f"[silver] aviso: columnas opcionales ausentes, quedarán en NULL: {faltan}")

    df = bronce.select(*[F.col(cols[d]).alias(d) if d in cols else F.lit(None).cast("string").alias(d) for d in ORDEN])

    # 2) Tipos; 3) Infinity/NaN -> NULL
    for c, t in TIPOS.items():
        df = df.withColumn(c, F.col(c).cast(t))
    for c in ("bytes_s", "pkts_s"):
        df = df.withColumn(c, F.when(F.isnan(c) | F.col(c).isin(float("inf"), float("-inf")), None).otherwise(F.col(c)))

    # 4) Fecha en varios formatos
    df = df.withColumn("ts", F.coalesce(*[F.to_timestamp(F.col("ts"), f) for f in FORMATOS_FECHA]))

    # 5) Etiquetas: todo carácter no ASCII (guion largo roto) -> "-"
    df = df.withColumn("etiqueta", F.regexp_replace(F.trim(F.regexp_replace("etiqueta", r"[^\x20-\x7E]+", "-")), r"\s+", " "))
    df = df.withColumn("src_ip", F.trim("src_ip")).withColumn("dst_ip", F.trim("dst_ip"))

    # 6) Duplicados exactos
    df = df.dropDuplicates()

    # 7) Cuarentena
    sin_ubicar = F.col("ts").isNull() | F.col("src_ip").isNull() | F.col("dst_ip").isNull()
    cuarentena = df.filter(sin_ubicar)
    limpio = df.filter(~sin_ubicar).withColumn("dia", F.to_date("ts"))

    limpio.write.mode("overwrite").partitionBy("dia").parquet(ruta("silver", "flujos"))
    cuarentena.write.mode("overwrite").parquet(ruta("quarantine", "flujos"))

    n_silver = spark.read.parquet(ruta("silver", "flujos")).count()
    n_cuar = spark.read.parquet(ruta("quarantine", "flujos")).count()
    n_inf = bronce.filter(F.col(cols["bytes_s"]).isin("Infinity", "-Infinity", "NaN")).count() if "bytes_s" in cols else 0
    print(f"[silver] bronze={n_bronce:,}  silver={n_silver:,}  cuarentena={n_cuar:,}  "
          f"duplicados eliminados={n_bronce - n_silver - n_cuar:,}  valores Infinity/NaN corregidos={n_inf:,}")
    print("[silver] filas por día:")
    spark.read.parquet(ruta("silver", "flujos")).groupBy("dia").count().orderBy("dia").show(truncate=False)
    print("[silver] etiquetas:")
    spark.read.parquet(ruta("silver", "flujos")).groupBy("etiqueta").count().orderBy(F.desc("count")).show(20, truncate=False)
    spark.stop()


if __name__ == "__main__":
    main()
