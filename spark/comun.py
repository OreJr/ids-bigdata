"""Configuración común del pipeline: rutas, conexión a PostgreSQL y sesión de Spark."""
import os
from pyspark.sql import SparkSession

# Rutas (dentro del contenedor de Spark: /home/jovyan/data es la carpeta ./data del proyecto)
RAW_DIR = os.getenv("RAW_DIR", "/home/jovyan/data/raw")      # CSV originales (fuente)
LAKE_DIR = os.getenv("LAKE_DIR", "/home/jovyan/data/lake")   # data lake: bronze / silver / gold / quarantine

# PostgreSQL (dentro de Docker el servidor se llama "postgres"; fuera, "localhost")
PG = {
    "host": os.getenv("PG_HOST", "postgres"),
    "port": os.getenv("PG_PORT", "5432"),
    "db": os.getenv("PG_DB", "ids"),
    "user": os.getenv("PG_USER", "ids"),
    "password": os.getenv("PG_PASSWORD", "ids_pass"),
}


def ruta(capa, nombre):
    return f"{LAKE_DIR}/{capa}/{nombre}"


def jdbc_url():
    # reWriteBatchedInserts agrupa los INSERT: la carga es varias veces más rápida
    return f"jdbc:postgresql://{PG['host']}:{PG['port']}/{PG['db']}?reWriteBatchedInserts=true"


def crear_spark(nombre):
    b = (
        SparkSession.builder.appName(nombre)
        .master(os.getenv("SPARK_MASTER", "local[*]"))
        .config("spark.driver.memory", os.getenv("SPARK_DRIVER_MEMORY", "6g"))
        .config("spark.sql.shuffle.partitions", os.getenv("SHUFFLE_PARTITIONS", "16"))
        # Conversiones tolerantes: un valor inválido se vuelve NULL en lugar de abortar el trabajo
        .config("spark.sql.ansi.enabled", "false")
        .config("spark.sql.legacy.timeParserPolicy", "CORRECTED")
        # Las fechas se leen y se escriben como "hora de pared", sin desplazamientos de zona horaria
        .config("spark.sql.session.timeZone", "UTC")
        .config("spark.driver.extraJavaOptions", "-Duser.timezone=UTC")
        # Reescribir solo las particiones afectadas (reejecutar un día no borra los demás)
        .config("spark.sql.sources.partitionOverwriteMode", "dynamic")
    )
    jar = os.getenv("PG_JDBC_JAR")
    if jar:
        b = b.config("spark.jars", jar)                       # jar local (sin internet)
    else:
        b = b.config("spark.jars.packages", "org.postgresql:postgresql:42.7.4")   # se descarga de Maven
    spark = b.getOrCreate()
    spark.sparkContext.setLogLevel("WARN")
    return spark
