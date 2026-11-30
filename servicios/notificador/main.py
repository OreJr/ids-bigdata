"""
svc-notificador · Puente entre PostgreSQL y el navegador.

  PostgreSQL ──NOTIFY──► este servicio (LISTEN) ──WebSocket──► página web

Mantiene UNA conexión a PostgreSQL escuchando los canales "alertas_nuevas" y
"bloqueos" (los llenan los triggers de sql/init/04_eventos.sql) y reenvía cada
aviso a todos los navegadores conectados a /ws. Así la web se entera al
instante, sin tener que preguntar cada pocos segundos.

Mensaje que recibe el navegador:
  {"canal": "alertas_nuevas", "datos": {"tipo": "alerta", "regla": "PORTSCAN", ...}}

Se conecta como svc_notificador, que solo puede conectarse (LISTEN no requiere más).
"""
import asyncio
import json
import logging
import os
from contextlib import asynccontextmanager

import psycopg
from fastapi import FastAPI, WebSocket, WebSocketDisconnect

DSN = os.getenv("DATABASE_URL", "postgresql://svc_notificador:notificador_pass@postgres:5432/ids")
CANALES = ("alertas_nuevas", "bloqueos")

log = logging.getLogger("uvicorn.error")
clientes: set[WebSocket] = set()
estado = {"conectado_a_postgres": False, "avisos_reenviados": 0}


async def difundir(mensaje: str) -> None:
    """Envía el mensaje a todos los navegadores; quita los que se desconectaron."""
    muertos = []
    for ws in list(clientes):
        try:
            await ws.send_text(mensaje)
        except Exception:
            muertos.append(ws)
    for ws in muertos:
        clientes.discard(ws)


async def escuchar_postgres() -> None:
    """Bucle infinito: escucha los canales y, si la conexión se cae, reintenta."""
    while True:
        try:
            # autocommit=True es imprescindible: un LISTEN dentro de una transacción
            # sin COMMIT no queda registrado y nunca llegaría ningún aviso.
            async with await psycopg.AsyncConnection.connect(DSN, autocommit=True) as conn:
                for canal in CANALES:
                    await conn.execute(f"LISTEN {canal}")
                estado["conectado_a_postgres"] = True
                log.info("Escuchando canales %s", ", ".join(CANALES))
                async for aviso in conn.notifies():
                    try:
                        datos = json.loads(aviso.payload)
                    except json.JSONDecodeError:
                        datos = aviso.payload
                    await difundir(json.dumps({"canal": aviso.channel, "datos": datos}, ensure_ascii=False))
                    estado["avisos_reenviados"] += 1
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log.warning("Conexión con PostgreSQL perdida (%s); reintento en 3 s", e)
        estado["conectado_a_postgres"] = False
        await asyncio.sleep(3)


@asynccontextmanager
async def ciclo_de_vida(app: FastAPI):
    tarea = asyncio.create_task(escuchar_postgres())
    yield
    tarea.cancel()


app = FastAPI(
    title="IDS · svc-notificador",
    description="Reenvía por WebSocket (ruta /ws) los eventos NOTIFY de PostgreSQL: alertas nuevas y cambios de bloqueo.",
    version="1.0.0",
    root_path=os.getenv("ROOT_PATH", ""),
    lifespan=ciclo_de_vida,
)


@app.get("/salud", tags=["sistema"], summary="Estado del puente PostgreSQL → WebSocket")
def salud():
    return {"servicio": "svc-notificador", **estado, "clientes_websocket": len(clientes),
            "canales": CANALES}


@app.websocket("/ws")
async def websocket(ws: WebSocket):
    await ws.accept()
    clientes.add(ws)
    await ws.send_text(json.dumps({"canal": "sistema", "datos": {"tipo": "bienvenida", "canales": CANALES}}))
    try:
        while True:                      # el navegador no necesita enviar nada; solo mantenemos la conexión
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        clientes.discard(ws)
