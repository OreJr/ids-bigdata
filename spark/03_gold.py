"""
GOLD · agregados listos para el negocio y para el modelo.
  gold/perfil_ip_minuto   una fila por (día, minuto, IP de origen): flujos, puertos y destinos distintos, bytes, ataques
  gold/resumen_dia        una fila por (día, etiqueta): flujos, IP de origen, bytes
Estas tablas alimentan los dashboards y servirían de entrada a un modelo de Spark MLlib.

Uso:  python 03_gold.py
"""
from pyspark.sql import functions as F
from comun import ruta, crear_spark


def main():
    spark = crear_spark("ids-gold")
    s = spark.read.parquet(ruta("silver", "flujos"))
    s = s.withColumn("es_ataque", (F.col("etiqueta") != "BENIGN").cast("int")) \
         .withColumn("bytes", F.coalesce("fwd_bytes", F.lit(0)) + F.coalesce("bwd_bytes", F.lit(0)))

    perfil = (s.groupBy("dia", F.date_trunc("minute", "ts").alias("minuto"), "src_ip")
                .agg(F.count("*").alias("flujos"),
                     F.countDistinct("dst_port").alias("puertos_distintos"),
                     F.countDistinct("dst_ip").alias("destinos_distintos"),
                     F.sum("bytes").alias("bytes"),
                     F.avg("pkts_s").alias("pkts_s_medio"),
                     F.sum("syn").alias("syn"),
                     F.sum("es_ataque").alias("flujos_ataque")))
    perfil.write.mode("overwrite").partitionBy("dia").parquet(ruta("gold", "perfil_ip_minuto"))

    resumen = (s.groupBy("dia", "etiqueta")
                 .agg(F.count("*").alias("flujos"), F.countDistinct("src_ip").alias("ips_origen"),
                      F.sum("bytes").alias("bytes")))
    resumen.write.mode("overwrite").partitionBy("dia").parquet(ruta("gold", "resumen_dia"))

    print("[gold] resumen por día y etiqueta:")
    spark.read.parquet(ruta("gold", "resumen_dia")).orderBy("dia", F.desc("flujos")).show(30, truncate=False)
    print("[gold] minutos con más puertos distintos desde una IP (candidatos a escaneo):")
    spark.read.parquet(ruta("gold", "perfil_ip_minuto")).orderBy(F.desc("puertos_distintos")).show(5, truncate=False)
    spark.stop()


if __name__ == "__main__":
    main()
