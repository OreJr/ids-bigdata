"""
svc-ingesta · Capa de velocidad de la arquitectura Lambda.

Recibe flujos de red "en vivo" (uno o un lote) y los inserta en core.flujos.
Al insertar, el trigger trg_flujos_reglas evalúa las reglas en ese mismo
momento; si se crea una alerta, el trigger de eventos hace NOTIFY y el
notificador la empuja al navegador por WebSocket.

Se conecta como svc_ingesta (mínimo privilegio, ver sql/init/06_roles_api.sql).
Documentación interactiva: http://localhost:8080/api/ingesta/docs
"""
import os
import random
import time
from contextlib import asynccontextmanager
from datetime import date, datetime, timedelta, timezone
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from typing import Literal

import psycopg
from fastapi import FastAPI, HTTPException, Query
from psycopg.rows import dict_row
from psycopg.types.string import TextLoader
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, Field

DSN = os.getenv("DATABASE_URL", "postgresql://svc_ingesta:ingesta_pass@postgres:5432/ids")
MAX_LOTE = 5000

# Red reservada para documentación (TEST-NET-3): las IP de los ataques simulados
# salen de aquí, así es fácil distinguirlos y borrarlos.
RED_SIMULACION = ip_network("203.0.113.0/24")
DESTINO_SIMULACION = "192.168.10.50"

COLUMNAS = ("ts", "flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "duration_us",
            "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes", "bytes_s", "pkts_s",
            "syn", "rst", "psh", "ack", "etiqueta")


def _configurar(conn: psycopg.Connection) -> None:
    # Las columnas inet se devuelven como texto ("10.0.0.1") en vez de objetos de Python
    conn.adapters.register_loader("inet", TextLoader)


# check: antes de entregar una conexión se comprueba que sigue viva; si PostgreSQL se
# reinició, las conexiones muertas se descartan y se abren nuevas (sin errores 500).
pool = ConnectionPool(DSN, min_size=1, max_size=5, open=False, configure=_configurar,
                      check=ConnectionPool.check_connection,
                      kwargs={"autocommit": True, "row_factory": dict_row})
etiquetas_validas: set[str] = set()
particiones_listas: set[date] = set()


@asynccontextmanager
async def ciclo_de_vida(app: FastAPI):
    pool.open(wait=True, timeout=30)
    with pool.connection() as conn:
        etiquetas_validas.update(r["etiqueta"] for r in conn.execute("SELECT etiqueta FROM ref.tipo_ataque"))
    yield
    pool.close()


app = FastAPI(
    title="IDS · svc-ingesta",
    description="Ingesta de flujos de red en vivo (capa de velocidad). Cada inserción dispara las reglas de detección.",
    version="1.0.0",
    root_path=os.getenv("ROOT_PATH", ""),
    lifespan=ciclo_de_vida,
)


# ---------------------------------------------------------------- modelos
class Flujo(BaseModel):
    """Un flujo de red (resumen de una conversación entre dos equipos)."""
    ts: datetime | None = Field(None, description="Momento del flujo (UTC). Si falta, se usa la hora actual.")
    flow_id: str | None = None
    src_ip: IPv4Address | IPv6Address
    src_port: int | None = Field(None, ge=0, le=65535)
    dst_ip: IPv4Address | IPv6Address
    dst_port: int | None = Field(None, ge=0, le=65535)
    protocol: int | None = Field(6, ge=0, le=255, description="6 = TCP, 17 = UDP")
    duration_us: int | None = Field(None, ge=0)
    fwd_pkts: int | None = Field(None, ge=0)
    bwd_pkts: int | None = Field(None, ge=0)
    fwd_bytes: int | None = Field(None, ge=0)
    bwd_bytes: int | None = Field(None, ge=0)
    bytes_s: float | None = None
    pkts_s: float | None = None
    syn: int | None = None
    rst: int | None = None
    psh: int | None = None
    ack: int | None = None
    etiqueta: str | None = Field(None, description="Etiqueta real si se conoce; si no, DESCONOCIDA.")

    model_config = {"json_schema_extra": {"example": {
        "src_ip": "10.0.0.5", "src_port": 51000, "dst_ip": "192.168.10.50", "dst_port": 22, "protocol": 6}}}


class RespuestaIngesta(BaseModel):
    insertados: int
    alertas_nuevas: list[dict]
    milisegundos: float


# ---------------------------------------------------------------- utilidades
def _utc(ts: datetime | None) -> datetime:
    """Normaliza a UTC sin zona horaria (así se guarda core.flujos.ts)."""
    if ts is None:
        return datetime.now(timezone.utc).replace(tzinfo=None)
    if ts.tzinfo is not None:
        ts = ts.astimezone(timezone.utc).replace(tzinfo=None)
    return ts


def _asegurar_particiones(conn: psycopg.Connection, dias: set[date]) -> None:
    for dia in dias - particiones_listas:
        try:
            conn.execute("SELECT core.fn_crear_particion(%s)", (dia,))
        except psycopg.errors.RaiseException as e:
            raise HTTPException(422, e.diag.message_primary)
        particiones_listas.add(dia)


def _alertas_desde(conn: psycopg.Connection, desde: datetime, ips: set[str]) -> list[dict]:
    return conn.execute(
        """SELECT id, regla, src_ip, dst_ip, dst_port, severidad, flujos, ventana, detalle
             FROM seg.alertas
            WHERE creada_en >= %s AND src_ip = ANY(%s::inet[])
            ORDER BY id""", (desde, list(ips))).fetchall()


def _copiar(conn: psycopg.Connection, filas: list[tuple]) -> None:
    with conn.cursor() as cur:
        # COPY = una sola sentencia para todo el lote: el trigger de reglas se dispara
        # una vez y ve todas las filas juntas en su tabla de transición.
        with cur.copy(f"COPY core.flujos ({', '.join(COLUMNAS)}) FROM STDIN") as copia:
            for fila in filas:
                copia.write_row(fila)


def _insertar(flujos: list[Flujo]) -> RespuestaIngesta:
    inicio = time.perf_counter()
    filas = []
    for f in flujos:
        etiqueta = f.etiqueta or "DESCONOCIDA"
        if etiqueta not in etiquetas_validas:
            raise HTTPException(422, f"Etiqueta desconocida: {etiqueta}")
        d = f.model_dump()
        d["ts"], d["etiqueta"] = _utc(f.ts), etiqueta
        d["src_ip"], d["dst_ip"] = str(f.src_ip), str(f.dst_ip)
        filas.append(tuple(d[c] for c in COLUMNAS))

    dias = {fila[0].date() for fila in filas}
    with pool.connection() as conn:
        _asegurar_particiones(conn, dias)
        marca = conn.execute("SELECT clock_timestamp() AS t").fetchone()["t"]
        for intento in (1, 2):
            try:
                _copiar(conn, filas)
                break
            except psycopg.errors.CheckViolation as e:
                # "no partition of relation ... found for row": la caché decía que la partición
                # existía, pero la base se recreó con el servicio encendido. Se olvida la caché
                # de esos días, se crean de nuevo y se reintenta una vez.
                if intento == 2 or "no partition" not in (e.diag.message_primary or ""):
                    raise HTTPException(422, e.diag.message_primary)
                particiones_listas.difference_update(dias)
                _asegurar_particiones(conn, dias)
            except (psycopg.errors.RaiseException, psycopg.errors.DataError,
                    psycopg.errors.IntegrityError) as e:
                raise HTTPException(422, e.diag.message_primary)
        alertas = _alertas_desde(conn, marca, {fila[2] for fila in filas})
    return RespuestaIngesta(insertados=len(filas), alertas_nuevas=alertas,
                            milisegundos=round((time.perf_counter() - inicio) * 1000, 1))


# ---------------------------------------------------------------- endpoints
@app.get("/salud", tags=["sistema"], summary="Comprueba la conexión a la base")
def salud():
    with pool.connection() as conn:
        conn.execute("SELECT 1")
    return {"servicio": "svc-ingesta", "estado": "ok"}


@app.post("/flujos", response_model=RespuestaIngesta, tags=["ingesta"],
          summary="Ingresa un flujo o un lote de flujos (máx. 5000)")
def ingresar_flujos(cuerpo: Flujo | list[Flujo]):
    flujos = cuerpo if isinstance(cuerpo, list) else [cuerpo]
    if not flujos:
        raise HTTPException(422, "El lote está vacío")
    if len(flujos) > MAX_LOTE:
        raise HTTPException(413, f"Lote demasiado grande ({len(flujos)} > {MAX_LOTE}); use la carga batch con Spark")
    return _insertar(flujos)


@app.post("/simular/{tipo}", tags=["simulador"],
          summary="Simula un ataque enviando sus flujos uno por uno, como llegarían en vivo")
def simular_ataque(
    tipo: Literal["portscan", "fuerza_bruta", "flood"],
    src_ip: IPv4Address | None = Query(None, description="IP atacante. Si falta, se elige una al azar de 203.0.113.0/24. "
                                                         "Repite la misma IP 3 veces para provocar un bloqueo."),
    cantidad: int | None = Query(None, ge=1, le=1000, description="Flujos a enviar (por defecto, lo justo para superar el umbral)"),
    pausa_ms: int = Query(0, ge=0, le=100, description="Pausa entre flujos, para verlos llegar de a poco"),
):
    ip = str(src_ip) if src_ip else str(RED_SIMULACION[random.randint(1, 254)])
    n = cantidad or {"portscan": 60, "fuerza_bruta": 35, "flood": 220}[tipo]

    # Todos los flujos caen en el mismo segundo (y por tanto en el mismo minuto que evalúan
    # las reglas); se separan por milisegundos para mantener el orden.
    base = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    puertos = random.sample(range(1, 65536), n) if tipo == "portscan" else None
    flujos = [
        Flujo(ts=base + timedelta(microseconds=i * 1000 % 1_000_000),
              src_ip=ip, src_port=random.randint(1024, 65535), dst_ip=DESTINO_SIMULACION,
              dst_port=puertos[i] if puertos else (22 if tipo == "fuerza_bruta" else 80),
              protocol=6, duration_us=random.randint(50, 5000), fwd_pkts=1, bwd_pkts=1,
              fwd_bytes=60, bwd_bytes=60, syn=1)
        for i in range(n)
    ]

    inicio = time.perf_counter()
    alertas: list[dict] = []
    for f in flujos:                     # uno por uno: cada INSERT es una transacción aparte
        alertas += _insertar([f]).alertas_nuevas
        if pausa_ms:
            time.sleep(pausa_ms / 1000)
    return {"tipo": tipo, "src_ip": ip, "flujos_enviados": n, "alertas_nuevas": alertas,
            "milisegundos": round((time.perf_counter() - inicio) * 1000, 1)}


@app.delete("/simulaciones", tags=["simulador"],
            summary="Borra los flujos y alertas de los ataques simulados (IPs 203.0.113.0/24)")
def borrar_simulaciones():
    with pool.connection() as conn, conn.transaction():
        a = conn.execute("DELETE FROM seg.alertas WHERE src_ip << %s::inet", (str(RED_SIMULACION),)).rowcount
        f = conn.execute("DELETE FROM core.flujos WHERE src_ip << %s::inet", (str(RED_SIMULACION),)).rowcount
    return {"alertas_borradas": a, "flujos_borrados": f,
            "nota": "Los bloqueos de esas IP se gestionan desde svc-consulta (desbloquear)."}
