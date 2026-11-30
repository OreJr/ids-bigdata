"""
svc-consulta · Capa de servicio de la arquitectura Lambda.

API de lectura y gestión que usa la página web: alertas, bloqueos, reglas,
investigación de IP, resúmenes, calidad de la detección, cargas y auditoría.
Casi todo se apoya en las funciones, procedimientos y vistas de PostgreSQL.

Se conecta como svc_consulta: lee todo, pero solo puede cambiar el estado de las
alertas (y borrarlas), el umbral/activación de las reglas, y hacer CRUD de la lista
de bloqueo, del catálogo de tipos de ataque y de los parámetros.
Cada cambio en reglas y bloqueos queda en seg.auditoria (trigger) con este usuario.
Documentación interactiva: http://localhost:8080/api/consulta/docs
"""
import os
from contextlib import asynccontextmanager
from datetime import date, datetime
from ipaddress import ip_address
from typing import Literal

import psycopg
from fastapi import FastAPI, HTTPException, Query
from psycopg.rows import dict_row
from psycopg.types.string import TextLoader
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, Field

DSN = os.getenv("DATABASE_URL", "postgresql://svc_consulta:consulta_pass@postgres:5432/ids")
Estado = Literal["nueva", "revisada", "descartada"]


def _configurar(conn: psycopg.Connection) -> None:
    conn.adapters.register_loader("inet", TextLoader)   # inet -> "10.0.0.1"


# check: antes de entregar una conexión se comprueba que sigue viva; si PostgreSQL se
# reinició, las conexiones muertas se descartan y se abren nuevas (sin errores 500).
pool = ConnectionPool(DSN, min_size=1, max_size=10, open=False, configure=_configurar,
                      check=ConnectionPool.check_connection,
                      kwargs={"autocommit": True, "row_factory": dict_row})


@asynccontextmanager
async def ciclo_de_vida(app: FastAPI):
    pool.open(wait=True, timeout=30)
    yield
    pool.close()


app = FastAPI(
    title="IDS · svc-consulta",
    description="Consulta y gestión del IDS: alertas, bloqueos, reglas, IPs, resúmenes, calidad de detección, "
                "cargas y auditoría.",
    version="1.0.0",
    root_path=os.getenv("ROOT_PATH", ""),
    lifespan=ciclo_de_vida,
)


# ---------------------------------------------------------------- utilidades
def consultar(sql: str, params: tuple | dict = ()) -> list[dict]:
    with pool.connection() as conn:
        try:
            return conn.execute(sql, params).fetchall()
        except psycopg.errors.InsufficientPrivilege as e:
            raise HTTPException(403, e.diag.message_primary)


def una(sql: str, params: tuple | dict = ()) -> dict | None:
    filas = consultar(sql, params)
    return filas[0] if filas else None


def validar_ip(ip: str) -> str:
    try:
        return str(ip_address(ip))
    except ValueError:
        raise HTTPException(422, f"IP inválida: {ip}")


def paginar(sql_base: str, params: dict, orden: str, pagina: int, tamano: int) -> dict:
    total = una(f"SELECT count(*) AS n FROM ({sql_base}) t", params)["n"]
    datos = consultar(f"{sql_base} ORDER BY {orden} LIMIT %(lim)s OFFSET %(off)s",
                      {**params, "lim": tamano, "off": (pagina - 1) * tamano})
    return {"total": total, "pagina": pagina, "tamano": tamano, "datos": datos}


# ---------------------------------------------------------------- sistema y panel
@app.get("/salud", tags=["sistema"], summary="Comprueba la conexión a la base")
def salud():
    una("SELECT 1 AS ok")
    return {"servicio": "svc-consulta", "estado": "ok"}


@app.get("/panel", tags=["panel"], summary="KPIs para el panel principal")
def panel():
    kpis = una("""
        SELECT (SELECT count(*) FROM core.flujos)                              AS flujos,
               (SELECT count(*) FROM seg.alertas)                              AS alertas,
               (SELECT count(*) FROM seg.alertas WHERE estado = 'nueva')       AS alertas_nuevas,
               (SELECT count(*) FROM seg.alertas WHERE severidad >= 3)         AS alertas_graves,
               (SELECT count(*) FROM seg.lista_bloqueo WHERE activa)           AS ips_bloqueadas,
               (SELECT max(fin) FROM core.cargas WHERE estado = 'ok')          AS ultima_carga""")
    kpis["alertas_por_regla"] = consultar(
        "SELECT regla, count(*) AS alertas FROM seg.alertas GROUP BY regla ORDER BY regla")
    kpis["alertas_por_hora"] = consultar(
        """SELECT date_trunc('hour', ventana) AS hora, regla, count(*) AS alertas
             FROM seg.alertas GROUP BY 1, 2 ORDER BY 1, 2""")
    return kpis


# ---------------------------------------------------------------- alertas
@app.get("/alertas", tags=["alertas"], summary="Lista de alertas con filtros y paginación")
def listar_alertas(
    estado: Estado | None = None,
    regla: str | None = None,
    src_ip: str | None = None,
    severidad_min: int | None = Query(None, ge=1, le=4),
    desde: datetime | None = Query(None, description="ventana >= desde"),
    hasta: datetime | None = Query(None, description="ventana < hasta"),
    pagina: int = Query(1, ge=1),
    tamano: int = Query(50, ge=1, le=500),
):
    condiciones, p = ["true"], {}
    if estado:
        condiciones.append("estado = %(estado)s"); p["estado"] = estado
    if regla:
        condiciones.append("regla = %(regla)s"); p["regla"] = regla
    if src_ip:
        condiciones.append("src_ip = %(ip)s::inet"); p["ip"] = validar_ip(src_ip)
    if severidad_min:
        condiciones.append("severidad >= %(sev)s"); p["sev"] = severidad_min
    if desde:
        condiciones.append("ventana >= %(desde)s"); p["desde"] = desde
    if hasta:
        condiciones.append("ventana < %(hasta)s"); p["hasta"] = hasta
    base = f"SELECT * FROM seg.alertas WHERE {' AND '.join(condiciones)}"
    return paginar(base, p, "creada_en DESC, id DESC", pagina, tamano)


@app.get("/alertas/diarias", tags=["alertas"], summary="Alertas por día y regla (vista seg.v_alertas_diarias)")
def alertas_diarias():
    return consultar("SELECT * FROM seg.v_alertas_diarias ORDER BY dia, regla")


class CambioEstado(BaseModel):
    estado: Estado


@app.patch("/alertas/{id_alerta}", tags=["alertas"], summary="Marca una alerta como revisada o descartada")
def cambiar_estado(id_alerta: int, cambio: CambioEstado):
    try:
        fila = una("UPDATE seg.alertas SET estado = %s WHERE id = %s RETURNING *", (cambio.estado, id_alerta))
    except psycopg.errors.RaiseException as e:          # trigger trg_alertas_estado
        raise HTTPException(409, e.diag.message_primary)
    if not fila:
        raise HTTPException(404, f"No existe la alerta {id_alerta}")
    return fila


@app.delete("/alertas/{id_alerta}", tags=["alertas"],
            summary="Borra una alerta (p. ej. un falso positivo); queda auditado")
def eliminar_alerta(id_alerta: int):
    fila = una("DELETE FROM seg.alertas WHERE id = %s RETURNING *", (id_alerta,))
    if not fila:
        raise HTTPException(404, f"No existe la alerta {id_alerta}")
    return {"eliminada": fila,
            "nota": "Si un bloqueo apuntaba a esta alerta, sigue igual pero sin enlace (alerta_id = NULL). "
                    "Si se reevalúa su día con las mismas reglas, la alerta vuelve a aparecer."}


# ---------------------------------------------------------------- bloqueos (CRUD completo)
# Create  POST   /bloqueos          bloqueo manual
# Read    GET    /bloqueos          lista (filtro activa/origen) · GET /bloqueos/{ip}
# Update  PATCH  /bloqueos/{ip}     desbloquear / volver a bloquear / cambiar motivo
# Delete  DELETE /bloqueos/{ip}     quitar la IP de la lista
# Todas las escrituras quedan en seg.auditoria (trigger trg_auditar_bloqueo) y avisan
# por WebSocket (triggers trg_bloqueo_notificar_*).
Origen = Literal["automatico", "manual"]


@app.get("/bloqueos", tags=["bloqueos"], summary="Lista de bloqueo (automáticos y manuales)")
def listar_bloqueos(activa: bool | None = None, origen: Origen | None = None):
    return consultar("""SELECT * FROM seg.lista_bloqueo
                         WHERE (%(activa)s::boolean IS NULL OR activa = %(activa)s)
                           AND (%(origen)s::text IS NULL OR origen = %(origen)s)
                         ORDER BY desde DESC""", {"activa": activa, "origen": origen})


@app.get("/bloqueos/{ip}", tags=["bloqueos"], summary="Un bloqueo, con la alerta que lo motivó")
def ver_bloqueo(ip: str):
    fila = una("""SELECT b.*, row_to_json(a) AS alerta
                    FROM seg.lista_bloqueo b
                    LEFT JOIN seg.alertas a ON a.id = b.alerta_id
                   WHERE b.ip = %s::inet""", (validar_ip(ip),))
    if not fila:
        raise HTTPException(404, f"La IP {ip} no está en la lista de bloqueo")
    return fila


class NuevoBloqueo(BaseModel):
    ip: str = Field(examples=["198.51.100.66"])
    motivo: str = Field(min_length=3, max_length=300, examples=["IP en lista negra externa"])


@app.post("/bloqueos", status_code=201, tags=["bloqueos"], summary="Bloquea una IP a mano; queda auditado")
def crear_bloqueo(nuevo: NuevoBloqueo):
    try:
        return una("""INSERT INTO seg.lista_bloqueo (ip, motivo, origen)
                      VALUES (%s::inet, %s, 'manual') RETURNING *""", (validar_ip(nuevo.ip), nuevo.motivo.strip()))
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409, f"La IP {nuevo.ip} ya está en la lista de bloqueo (use PATCH para cambiarla)")


class CambioBloqueo(BaseModel):
    activa: bool | None = Field(None, description="false = desbloquear; true = volver a bloquear")
    motivo: str | None = Field(None, min_length=3, max_length=300)


@app.patch("/bloqueos/{ip}", tags=["bloqueos"], summary="Desbloquea, vuelve a bloquear o cambia el motivo; queda auditado")
def cambiar_bloqueo(ip: str, cambio: CambioBloqueo):
    if cambio.activa is None and cambio.motivo is None:
        raise HTTPException(422, "Indique activa y/o motivo")
    fila = una("""UPDATE seg.lista_bloqueo
                     SET activa = coalesce(%(activa)s, activa), motivo = coalesce(%(motivo)s, motivo)
                   WHERE ip = %(ip)s::inet RETURNING *""",
               {"activa": cambio.activa, "motivo": cambio.motivo and cambio.motivo.strip(), "ip": validar_ip(ip)})
    if not fila:
        raise HTTPException(404, f"La IP {ip} no está en la lista de bloqueo")
    return fila


@app.delete("/bloqueos/{ip}", tags=["bloqueos"], summary="Quita una IP de la lista de bloqueo; queda auditado")
def eliminar_bloqueo(ip: str):
    fila = una("DELETE FROM seg.lista_bloqueo WHERE ip = %s::inet RETURNING *", (validar_ip(ip),))
    if not fila:
        raise HTTPException(404, f"La IP {ip} no está en la lista de bloqueo")
    return {"eliminado": fila,
            "nota": "Si la IP vuelve a acumular alertas graves, el trigger de respuesta la bloqueará de nuevo."}


# ---------------------------------------------------------------- reglas
@app.get("/reglas", tags=["reglas"], summary="Reglas de detección y sus umbrales")
def listar_reglas():
    return consultar("SELECT * FROM ref.reglas ORDER BY codigo")


class CambioRegla(BaseModel):
    umbral: int | None = Field(None, gt=0)
    activa: bool | None = None


@app.patch("/reglas/{codigo}", tags=["reglas"], summary="Ajusta el umbral o activa/desactiva una regla; queda auditado")
def cambiar_regla(codigo: str, cambio: CambioRegla):
    if cambio.umbral is None and cambio.activa is None:
        raise HTTPException(422, "Indique umbral y/o activa")
    fila = una("""UPDATE ref.reglas
                     SET umbral = coalesce(%(umbral)s, umbral), activa = coalesce(%(activa)s, activa)
                   WHERE codigo = %(codigo)s RETURNING *""",
               {"umbral": cambio.umbral, "activa": cambio.activa, "codigo": codigo})
    if not fila:
        raise HTTPException(404, f"No existe la regla {codigo}")
    return fila


@app.post("/reglas/reevaluar", tags=["reglas"],
          summary="Recalcula las alertas de un día con los umbrales actuales (CALL seg.sp_reevaluar_reglas)")
def reevaluar(fecha: date):
    antes = una("SELECT count(*) AS n FROM seg.alertas WHERE ventana >= %s AND ventana < %s::date + 1",
                (fecha, fecha))["n"]
    with pool.connection() as conn:
        conn.execute("CALL seg.sp_reevaluar_reglas(%s)", (fecha,))
    despues = consultar("""SELECT regla, count(*) AS alertas FROM seg.alertas
                            WHERE ventana >= %s AND ventana < %s::date + 1 GROUP BY regla ORDER BY regla""",
                        (fecha, fecha))
    return {"fecha": fecha, "alertas_antes": antes,
            "alertas_despues": sum(r["alertas"] for r in despues), "por_regla": despues}


# ---------------------------------------------------------------- catálogo de tipos de ataque (CRUD)
# Las protecciones viven en la base: la clave foránea de core.flujos impide borrar una etiqueta en
# uso, y el trigger trg_proteger_tipo_ataque impide tocar BENIGN y DESCONOCIDA. Todo queda auditado.
SISTEMA_ETIQUETAS = ("BENIGN", "DESCONOCIDA")


def _error_bd(e: psycopg.Error, que: str) -> HTTPException:
    """Traduce los errores de PostgreSQL del CRUD a respuestas HTTP con un mensaje claro."""
    if isinstance(e, psycopg.errors.UniqueViolation):
        return HTTPException(409, f"{que} ya existe")
    if isinstance(e, psycopg.errors.ForeignKeyViolation):
        return HTTPException(409, f"No se puede borrar: {que[:1].lower() + que[1:]} está en uso por otros "
                                  "datos (clave foránea)")
    if isinstance(e, psycopg.errors.CheckViolation):
        if e.diag.constraint_name == "ck_bloqueo_min_alertas":
            return HTTPException(422, "bloqueo_min_alertas debe ser un número entero positivo")
        return HTTPException(422, f"Valor no válido para {que} ({e.diag.constraint_name})")
    if isinstance(e, psycopg.errors.RaiseException):          # trigger de protección
        return HTTPException(409, e.diag.message_primary)
    if isinstance(e, psycopg.errors.InsufficientPrivilege):
        return HTTPException(403, e.diag.message_primary)
    return HTTPException(422, e.diag.message_primary or str(e))


def escribir(sql: str, params: tuple | dict, que: str) -> dict | None:
    """Como una(), pero para INSERT/UPDATE/DELETE del CRUD: traduce los errores de la base."""
    with pool.connection() as conn:
        try:
            return conn.execute(sql, params).fetchone()
        except psycopg.Error as e:
            raise _error_bd(e, que)


@app.get("/tipos-ataque", tags=["catálogos"], summary="Catálogo de tipos de ataque, con cuántos flujos usa cada uno")
def listar_tipos():
    return consultar("""SELECT t.etiqueta, t.categoria, t.es_ataque, coalesce(c.n, 0) AS flujos,
                               t.etiqueta = ANY(%s) AS sistema
                          FROM ref.tipo_ataque t
                          LEFT JOIN (SELECT etiqueta, count(*) AS n FROM core.flujos GROUP BY etiqueta) c
                                 USING (etiqueta)
                         ORDER BY t.es_ataque, t.categoria, t.etiqueta""", (list(SISTEMA_ETIQUETAS),))


class NuevoTipo(BaseModel):
    etiqueta: str = Field(min_length=1, max_length=60, examples=["DNS Tunneling"])
    categoria: str = Field(min_length=1, max_length=60, examples=["Exfiltración"])
    es_ataque: bool = True


class CambioTipo(BaseModel):
    categoria: str | None = Field(None, min_length=1, max_length=60)
    es_ataque: bool | None = None


@app.post("/tipos-ataque", status_code=201, tags=["catálogos"], summary="Añade un tipo de ataque; queda auditado")
def crear_tipo(nuevo: NuevoTipo):
    etiqueta, categoria = nuevo.etiqueta.strip(), nuevo.categoria.strip()
    if not etiqueta or "/" in etiqueta:
        raise HTTPException(422, "La etiqueta no puede estar vacía ni contener \"/\"")
    return escribir("""INSERT INTO ref.tipo_ataque (etiqueta, categoria, es_ataque) VALUES (%s, %s, %s)
                       RETURNING *""", (etiqueta, categoria, nuevo.es_ataque), f"La etiqueta \"{etiqueta}\"")


@app.patch("/tipos-ataque/{etiqueta}", tags=["catálogos"], summary="Cambia la categoría o si es ataque; queda auditado")
def cambiar_tipo(etiqueta: str, cambio: CambioTipo):
    if cambio.categoria is None and cambio.es_ataque is None:
        raise HTTPException(422, "Indique categoria y/o es_ataque")
    fila = escribir("""UPDATE ref.tipo_ataque
                          SET categoria = coalesce(%(categoria)s, categoria), es_ataque = coalesce(%(es_ataque)s, es_ataque)
                        WHERE etiqueta = %(etiqueta)s RETURNING *""",
                    {"categoria": cambio.categoria and cambio.categoria.strip(), "es_ataque": cambio.es_ataque,
                     "etiqueta": etiqueta}, f"La etiqueta \"{etiqueta}\"")
    if not fila:
        raise HTTPException(404, f"No existe la etiqueta {etiqueta}")
    return fila


@app.delete("/tipos-ataque/{etiqueta}", tags=["catálogos"], summary="Borra un tipo de ataque sin flujos; queda auditado")
def eliminar_tipo(etiqueta: str):
    fila = escribir("DELETE FROM ref.tipo_ataque WHERE etiqueta = %s RETURNING *", (etiqueta,),
                    f"La etiqueta \"{etiqueta}\"")
    if not fila:
        raise HTTPException(404, f"No existe la etiqueta {etiqueta}")
    return {"eliminado": fila}


# ---------------------------------------------------------------- parámetros (CRUD)
class NuevoParametro(BaseModel):
    clave: str = Field(pattern=r"^[a-z][a-z0-9_]{0,59}$", examples=["retencion_dias"],
                       description="minúsculas, números y _; empieza por letra")
    valor: str = Field(min_length=1, max_length=200, examples=["30"])


class CambioParametro(BaseModel):
    valor: str = Field(min_length=1, max_length=200)


@app.get("/parametros", tags=["catálogos"], summary="Parámetros de configuración (ref.parametros)")
def listar_parametros():
    return consultar("SELECT clave, valor, clave = 'bloqueo_min_alertas' AS sistema FROM ref.parametros ORDER BY clave")


@app.post("/parametros", status_code=201, tags=["catálogos"], summary="Añade un parámetro; queda auditado")
def crear_parametro(nuevo: NuevoParametro):
    return escribir("INSERT INTO ref.parametros (clave, valor) VALUES (%s, %s) RETURNING *",
                    (nuevo.clave, nuevo.valor.strip()), f"El parámetro {nuevo.clave}")


@app.patch("/parametros/{clave}", tags=["catálogos"], summary="Cambia el valor de un parámetro; queda auditado")
def cambiar_parametro(clave: str, cambio: CambioParametro):
    fila = escribir("UPDATE ref.parametros SET valor = %s WHERE clave = %s RETURNING *",
                    (cambio.valor.strip(), clave), f"El parámetro {clave}")
    if not fila:
        raise HTTPException(404, f"No existe el parámetro {clave}")
    return fila


@app.delete("/parametros/{clave}", tags=["catálogos"], summary="Borra un parámetro; queda auditado")
def eliminar_parametro(clave: str):
    fila = escribir("DELETE FROM ref.parametros WHERE clave = %s RETURNING *", (clave,), f"El parámetro {clave}")
    if not fila:
        raise HTTPException(404, f"No existe el parámetro {clave}")
    return {"eliminado": fila}


# ---------------------------------------------------------------- investigar IP
@app.get("/ips/top", tags=["ips"], summary="IPs más peligrosas (vista seg.v_top_ips)")
def top_ips(limite: int = Query(10, ge=1, le=100)):
    return consultar("SELECT * FROM seg.v_top_ips ORDER BY riesgo DESC, alertas DESC LIMIT %s", (limite,))


@app.get("/ips/{ip}", tags=["ips"], summary="Ficha de una IP: riesgo, perfil, bloqueo y alertas")
def investigar_ip(ip: str,
                  desde: datetime | None = Query(None, description="para el riesgo; por defecto, todo"),
                  hasta: datetime | None = None):
    ip = validar_ip(ip)
    riesgo = una("SELECT seg.fn_riesgo_ip(%s::inet, coalesce(%s, '-infinity'::timestamp), "
                 "coalesce(%s, 'infinity'::timestamp)) AS r", (ip, desde, hasta))["r"]
    poblada = una("SELECT ispopulated FROM pg_matviews WHERE schemaname = 'core' AND matviewname = 'mv_perfil_ip'")
    perfil = una("SELECT * FROM core.mv_perfil_ip WHERE src_ip = %s::inet", (ip,)) \
        if poblada and poblada["ispopulated"] else None
    trafico = consultar("""SELECT etiqueta, count(*) AS flujos, min(ts) AS primera_vez, max(ts) AS ultima_vez
                             FROM core.flujos WHERE src_ip = %s::inet GROUP BY etiqueta ORDER BY 2 DESC""", (ip,))
    return {
        "ip": ip,
        "riesgo": riesgo,
        "bloqueo": una("SELECT * FROM seg.lista_bloqueo WHERE ip = %s::inet", (ip,)),
        "perfil": perfil,
        "perfil_nota": None if perfil or (poblada and poblada["ispopulated"]) else
                       "El perfil aún no se ha calculado: POST /perfiles/refrescar",
        "trafico_por_etiqueta": trafico,
        "alertas": consultar("SELECT * FROM seg.alertas WHERE src_ip = %s::inet ORDER BY ventana DESC LIMIT 100", (ip,)),
    }


@app.post("/perfiles/refrescar", tags=["ips"], summary="Recalcula el perfil por IP (CALL seg.sp_refrescar_perfiles)")
def refrescar_perfiles():
    with pool.connection() as conn:
        conn.execute("CALL seg.sp_refrescar_perfiles()")
    return {"ips_con_perfil": una("SELECT count(*) AS n FROM core.mv_perfil_ip")["n"]}


# ---------------------------------------------------------------- resúmenes y calidad
@app.get("/resumen/{fecha}", tags=["resúmenes"], summary="Ataques etiquetados de un día (seg.fn_resumen_ataques)")
def resumen_dia(fecha: date):
    return consultar("SELECT * FROM seg.fn_resumen_ataques(%s)", (fecha,))


@app.get("/ataques-por-dia", tags=["resúmenes"], summary="Flujos por día y tipo de tráfico (vista seg.v_ataques_por_dia)")
def ataques_por_dia():
    return consultar("SELECT * FROM seg.v_ataques_por_dia ORDER BY dia, flujos DESC")


@app.get("/deteccion", tags=["resúmenes"],
         summary="Calidad de la detección por reglas frente a la etiqueta real (seg.fn_tasa_deteccion)")
def tasa_deteccion(desde: date, hasta: date):
    if hasta < desde:
        raise HTTPException(422, "hasta debe ser >= desde")
    return una("SELECT * FROM seg.fn_tasa_deteccion(%s, %s)", (desde, hasta))


# ---------------------------------------------------------------- pipeline y auditoría
@app.get("/cargas", tags=["pipeline"], summary="Historial de cargas batch (vista seg.v_cargas)")
def cargas():
    return consultar("SELECT * FROM seg.v_cargas ORDER BY inicio DESC")


@app.get("/rechazados", tags=["pipeline"], summary="Filas rechazadas por el procedimiento de carga, por motivo")
def rechazados(dia: date | None = None):
    # El día sale de la carga que rechazó la fila (clave foránea carga_id), así también
    # se cuentan las filas sin timestamp.
    return consultar("""SELECT c.dia, r.motivo, count(*) AS filas
                          FROM staging.rechazados r
                          JOIN core.cargas c ON c.id = r.carga_id
                         WHERE %(dia)s::date IS NULL OR c.dia = %(dia)s::date
                         GROUP BY 1, 2 ORDER BY 1, 3 DESC""", {"dia": dia})


@app.get("/auditoria", tags=["auditoría"], summary="Registro de cambios en reglas, parámetros y bloqueos")
def auditoria(tabla: str | None = Query(None, examples=["ref.reglas"]),
              pagina: int = Query(1, ge=1), tamano: int = Query(50, ge=1, le=500)):
    if tabla:
        return paginar("SELECT * FROM seg.auditoria WHERE tabla = %(tabla)s", {"tabla": tabla},
                       "id DESC", pagina, tamano)
    return paginar("SELECT * FROM seg.auditoria", {}, "id DESC", pagina, tamano)
