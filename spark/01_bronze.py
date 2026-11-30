"""
BRONZE · ingesta cruda.
Lee los CSV originales TAL CUAL (todo como texto) y los guarda en Parquet, sin limpiar nada.
Lo único que se hace es lo mínimo para que Parquet los acepte: nombres de columna sin símbolos y únicos.
Se añade de dónde vino cada fila (_archivo) y cuándo se ingirió (_ingesta).

Uso:  python 01_bronze.py [--entrada /ruta/*.csv] [--codificacion UTF-8]
"""
import argparse, os, re
from pyspark.sql import functions as F
from comun import RAW_DIR, ruta, crear_spark


def nombres_validos(columnas):
    """Parquet no acepta espacios ni símbolos en los nombres; las columnas repetidas se numeran."""
    vistos, salida = {}, []
    for c in columnas:
        n = re.sub(r"[^A-Za-z0-9]+", "_", c.strip()).strip("_") or "col"
        vistos[n] = vistos.get(n, 0) + 1
        salida.append(n if vistos[n] == 1 else f"{n}_{vistos[n]}")
    return salida


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--entrada", default=f"{RAW_DIR}/*.csv")
    ap.add_argument("--codificacion", default="UTF-8")
    a = ap.parse_args()

    spark = crear_spark("ids-bronze")
    df = (spark.read.option("header", True).option("inferSchema", False)
          .option("encoding", a.codificacion).csv(a.entrada))
    df = df.toDF(*nombres_validos(df.columns))
    df = (df.withColumn("_archivo", F.regexp_extract(F.input_file_name(), r"([^/]+)$", 1))
            .withColumn("_ingesta", F.current_timestamp()))

    destino = ruta("bronze", "flujos")
    # Se reemplaza solo la partición del archivo que se está ingiriendo (reejecutar es seguro)
    df.write.mode("overwrite").partitionBy("_archivo").parquet(destino)

    total = spark.read.parquet(destino).count()
    print(f"[bronze] {total:,} filas en {destino}")
    print(f"[bronze] {len(df.columns)} columnas; ejemplo: {df.columns[:8]}")
    spark.stop()


if __name__ == "__main__":
    main()
