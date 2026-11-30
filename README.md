# IDS Big Data · Detección de intrusiones en red

Sistema de **detección de intrusiones** construido como un proyecto de big data con la metodología que usa hoy la
industria, sobre el dataset **CIC-IDS2017** (flujos de red etiquetados como tráfico normal o como ataque).

- **Docker**: todo corre en contenedores (`docker-compose.yml`).
- **Procedimientos, funciones y triggers** en PostgreSQL: cargan los datos, detectan ataques, bloquean IPs, auditan
  cambios y avisan en tiempo real.
- **Microservicios y API**: tres servicios FastAPI detrás de un gateway nginx, con documentación Swagger.
- **Página web**: panel de monitoreo tipo SOC con mapa de amenazas y alertas en vivo → **http://localhost:8080**
- **Big data**: data lake con capas *medallion* (Bronze → Silver → Gold) procesado con **Spark**.

## Arquitectura (Lambda)

```
 CAPA BATCH (Spark)                                      CAPA DE VELOCIDAD
 CSV crudo → Bronze → Silver → Gold                      flujos en vivo / simulador
    (Parquet en ./data/lake)  │                                   │
                              │ JDBC                         svc-ingesta
                              ▼                                   │
                PostgreSQL 16:  staging ──sp_cargar_dia──► core.flujos ◄┘
                                                              │ triggers (reglas)
                                                              ▼
                                   seg.alertas ──► bloqueo automático ──► auditoría
                                        │ NOTIFY
 CAPA DE SERVICIO                       ▼
   Navegador ◄── gateway nginx :8080 ◄── svc-notificador (WebSocket)
                       │
                       └─► svc-consulta (API REST) ──► PostgreSQL
```

- **Batch**: Spark limpia el CSV por capas y lo carga a PostgreSQL; un procedimiento lo pasa a la tabla final
  y los triggers generan las alertas.
- **Velocidad**: cada flujo que llega por la API se inserta al momento; los triggers lo evalúan en esa misma
  inserción y, si hay alerta, PostgreSQL avisa con `NOTIFY` → el notificador la empuja al navegador por WebSocket.
- **Servicio**: la página web y la API de consulta leen de las funciones y vistas de PostgreSQL.

## Requisitos
- **Docker Desktop** (en Windows, con WSL2). Unos 12 GB de RAM libres para Spark + PostgreSQL.
- **Python 3** en el equipo, solo para generar los datos sintéticos (usa únicamente la biblioteca estándar).
- Conexión a internet la primera vez (descarga de imágenes y del driver JDBC de PostgreSQL).

## Puesta en marcha (comandos probados en Windows / PowerShell)

Desde la carpeta del proyecto:

```powershell
# 1) Levantar todo (la primera vez construye los microservicios y crea la base con sus triggers
#    y con los datos de prueba del seed: sql/init/07_seed.sql, día 2017-07-03)
docker compose up -d --build
docker compose ps                     # esperar a que postgres diga "healthy"
#    -> la web ya funciona con datos en http://localhost:8080 (los pasos 2-4 son la parte de big data)

# 2) Datos de prueba: tráfico sintético con ataques conocidos, en el formato crudo de CIC-IDS2017
python tools/generar_sintetico.py --dia 2017-07-05 --filas 200000 --salida data/sintetico_2017-07-05.csv --semilla 42
python tools/a_formato_cic.py --entrada data/sintetico_2017-07-05.csv --salida data/raw/cic_2017-07-05.csv --semilla 42

# 3) Pipeline de Spark (dentro del contenedor; usar spark-submit, no python)
docker compose exec spark pip install psycopg2-binary
docker compose exec spark spark-submit /home/jovyan/spark/01_bronze.py
docker compose exec spark spark-submit /home/jovyan/spark/02_silver.py
docker compose exec spark spark-submit /home/jovyan/spark/03_gold.py
docker compose exec spark spark-submit --packages org.postgresql:postgresql:42.7.4 /home/jovyan/spark/04_cargar_postgres.py --dia 2017-07-05 --llamar-procedimiento

# 4) Índices (a propósito DESPUÉS de la carga masiva)
docker compose exec postgres psql -U ids -d ids -f /sql/04_indices.sql
```

Listo: abre **http://localhost:8080**. Para ver la detección en tiempo real, entra en **Simulador en vivo** y lanza
un ataque (tres ataques con la misma IP provocan un bloqueo automático).

| Dirección | Qué es |
|---|---|
| http://localhost:8080 | Página web (panel SOC) |
| http://localhost:8080/api/consulta/docs | Swagger de svc-consulta |
| http://localhost:8080/api/ingesta/docs | Swagger de svc-ingesta |
| http://localhost:8080/api/notificador/docs | Swagger de svc-notificador (WebSocket en `/ws`) |
| http://localhost:3000 | Metabase (conexión: host `postgres`, puerto `5432`, base `ids`, usuario `ids` / `ids_pass`) |
| http://localhost:8888/?token=ids | Jupyter (Spark) |
| `localhost:5432` | PostgreSQL (`ids` / `ids_pass`) |

Otros comandos útiles:

```powershell
docker compose exec postgres psql -U ids -d ids -f /sql/05_demo.sql   # demostración (deja el umbral de PORTSCAN en 80)
docker compose exec postgres psql -U ids -d ids                       # consola SQL (usa \pset pager off)
docker compose stop                                                    # apagar sin borrar nada
docker compose down -v                                                 # borrar TODO, incluida la base (empezar de cero)
```

- Recargar un día ya cargado: añade `--reemplazar` al paso `04_cargar_postgres.py`. Sin `--reemplazar`, si el día ya
  está cargado el script se detiene al principio (unos segundos, sin arrancar Spark ni copiar nada) y retira de
  `staging` cualquier resto de un intento anterior. Si el procedimiento rechaza la carga, o el día no tiene datos en
  Silver, tampoco deja nada en `staging`.
- PostgreSQL, los microservicios y el gateway tienen `restart: unless-stopped`: si Docker Desktop arranca con Windows,
  la web vuelve sola tras reiniciar el equipo. Spark y Metabase no, para no ocupar memoria si no se usan.
- `sql/init/` solo se ejecuta cuando el volumen de PostgreSQL está vacío. Si cambias esos archivos, aplica el cambio a
  mano o empieza de cero con `docker compose down -v`.

## Estructura

```
docker-compose.yml        postgres · spark (Jupyter) · metabase · 3 microservicios · gateway
sql/init/                 Se ejecutan solos la primera vez (volumen vacío), en orden:
  00_airflow_db.sql         base "airflow" (reservada para orquestación futura)
  01_esquema.sql            esquemas ref/staging/core/seg, tablas, particiones por día, vista materializada
  02_funciones_procedimientos.sql
  03_triggers.sql           validación, reglas de detección, bloqueo, estados, auditoría, protección de datos del sistema
  04_eventos.sql            triggers que hacen pg_notify (alertas_nuevas, bloqueos)
  05_vistas.sql             vistas para la API y Metabase
  06_roles_api.sql          un usuario por microservicio con el mínimo privilegio
  07_seed.sql               datos de prueba (2017-07-03): ~19 000 flujos cargados con el procedimiento
sql/manual/               Se ejecutan a mano: 04_indices.sql, 05_demo.sql
spark/                    Pipeline: comun.py, 01_bronze.py, 02_silver.py, 03_gold.py, 04_cargar_postgres.py
servicios/                Microservicios FastAPI (cada uno con main.py, Dockerfile, requirements.txt)
  ingesta/                  flujos (CRUD: POST, GET, DELETE /flujos), POST /simular/{tipo}, DELETE /simulaciones
  consulta/                 panel, alertas (+DELETE), bloqueos, tipos de ataque y parámetros (CRUD), reglas, IPs,
                            resúmenes, detección, cargas, auditoría
  notificador/              LISTEN de PostgreSQL → WebSocket /ws
gateway/nginx.conf        Único punto de entrada (puerto 8080): web + /api/... + /ws
web/                      Página web: HTML, CSS y JavaScript sin librerías (módulos ES)
tools/                    generar_sintetico.py, a_formato_cic.py, escuchar_eventos.py (prueba de NOTIFY)
docs/                     Entregables: documento_proyecto.pdf (4 páginas; fuente .html), diagrama_er.png, arquitectura.png
data/raw/                 CSV de entrada (sintéticos o los originales de CIC-IDS2017)
data/lake/                Se crea solo: bronze/ silver/ gold/ quarantine/
```

## Qué contiene la base de datos

Esquemas: `ref` (catálogos y parámetros), `staging` (entrada sin registro WAL), `core` (datos), `seg` (seguridad).

**Modelo relacional**: 7 tablas relacionadas por claves foráneas, más 3 de apoyo (`staging.flujos`, `ref.parametros`,
`seg.auditoria`).

| Relación (clave foránea) | Significado |
|---|---|
| `core.flujos.etiqueta` → `ref.tipo_ataque` | tipo de tráfico real del flujo |
| `core.flujos.carga_id` → `core.cargas` | carga batch de la que viene (NULL = llegó en vivo) |
| `staging.rechazados.carga_id` → `core.cargas` | carga que rechazó la fila |
| `seg.alertas.regla` → `ref.reglas` | regla que generó la alerta |
| `seg.lista_bloqueo.alerta_id` → `seg.alertas` | última alerta grave que motivó el bloqueo (NULL si es manual) |

Normalizado hasta 3FN, con dos copias **deliberadas** de datos históricos (como el precio en una línea de factura):
`seg.alertas.severidad` guarda la severidad de la regla *en el momento* de la alerta, y `seg.lista_bloqueo.alertas` /
`core.cargas.filas_*` guardan el recuento en el momento del bloqueo o de la carga.

| Objeto | Tipo | Qué hace |
|---|---|---|
| `core.sp_cargar_dia(fecha, reemplazar)` | **Procedimiento** | Mueve un día de `staging` a `core` **hora por hora con COMMIT por lote**; las filas inválidas van a `staging.rechazados` con su motivo; registra la carga en `core.cargas`. |
| `seg.sp_reevaluar_reglas(fecha)` | Procedimiento | Recalcula las alertas de un día con los umbrales actuales, sin recargar datos. |
| `seg.sp_refrescar_perfiles()` | Procedimiento | Refresca la vista materializada `core.mv_perfil_ip`. |
| `core.sp_purgar_particiones(fecha)` | Procedimiento | Elimina los días anteriores a una fecha con un `DROP` instantáneo. |
| `seg.fn_riesgo_ip(ip, desde, hasta)` | **Función** | Puntaje de riesgo 0–100 de una IP. |
| `seg.fn_es_portscan(ip, desde, ventana)` | Función | ¿La IP escaneó puertos en esa ventana? |
| `seg.fn_resumen_ataques(fecha)` | Función | Ataques etiquetados del día por categoría. |
| `seg.fn_tasa_deteccion(desde, hasta)` | Función | **Precisión, exhaustividad y F1** de las reglas frente a la etiqueta real. |
| `core.fn_crear_particion(dia)` | Función | Crea la partición de un día (solo fechas entre 2017-01-01 y mañana). |
| `trg_flujos_validar` | **Trigger** (por fila, BEFORE) | Rechaza puertos fuera de rango y duraciones negativas, incluso en inserciones manuales. |
| `trg_flujos_reglas` | Trigger (**por sentencia**, AFTER) | Detecta PORTSCAN, FUERZA_BRUTA y FLOOD y crea alertas (ver abajo sus dos modos). |
| `trg_alertas_respuesta` | Trigger (por sentencia) | IP con ≥ 3 alertas graves → `seg.lista_bloqueo` (respuesta automática). |
| `trg_alertas_estado` | Trigger (por fila, BEFORE UPDATE) | Una alerta gestionada no puede volver a "nueva". |
| `trg_alertas_notificar`, `trg_bloqueo_notificar_*` | Triggers (por sentencia) | `pg_notify` en los canales `alertas_nuevas` y `bloqueos` (tiempo real). |
| `trg_auditar_*` | Triggers (por fila) | Auditan `ref.reglas`, `ref.parametros`, `ref.tipo_ataque` y `seg.lista_bloqueo`, y las alertas borradas desde la API, con el usuario real (`session_user`). |
| `trg_proteger_tipo_ataque`, `trg_proteger_parametros` | Triggers (por fila, BEFORE) | Impiden borrar o cambiar datos de los que depende la lógica: las etiquetas `BENIGN` y `DESCONOCIDA` y el parámetro `bloqueo_min_alertas`. |
| `seg.v_alertas_diarias`, `v_top_ips`, `v_ataques_por_dia`, `v_cargas` | Vistas | Consultas listas para la API y Metabase. |

**Reglas** (tabla `ref.reglas`, ajustables desde la web): PORTSCAN (≥ 50 puertos distintos por minuto, sev 3),
FUERZA_BRUTA (≥ 30 flujos a los puertos 21/22 por minuto, sev 3), FLOOD (≥ 200 flujos al mismo destino:puerto por
minuto, sev 4).

**El trigger de reglas tiene dos modos** (SQL dinámico): con lotes grandes (> 5000 filas, carga masiva) cuenta solo
las filas nuevas; con lotes pequeños (ingesta en vivo, a menudo 1 fila por INSERT) recuenta en `core.flujos` los flujos
de ese minuto e IP. Sin esto, un flujo en vivo nunca alcanzaría el umbral por sí solo.

**Seguridad (mínimo privilegio)**: cada microservicio entra con su usuario. `svc_consulta` lee todo y solo puede
cambiar el estado de las alertas (y borrarlas), el umbral/activación de las reglas, y hacer CRUD completo (`POST`, `GET`,
`PATCH`, `DELETE`) de la lista de bloqueo, del catálogo de tipos de ataque y de los parámetros;
`svc_ingesta` inserta, lee y borra flujos (solo los que no vienen de una carga batch) y crea particiones; `svc_notificador` solo se conecta. Lo que exige más permisos lo
hacen funciones `SECURITY DEFINER` concretas. Nadie salvo el dueño puede escribir en la auditoría.

## La página web
Panel de monitoreo con estética de "red de nodos" (rojo/coral = ataque, azul = tráfico normal), sin librerías externas.

| Sección | Qué permite |
|---|---|
| Panel | KPIs, **mapa de amenazas** animado en vivo, actividad, alertas por hora, composición del tráfico, IPs más peligrosas |
| Alertas | Filtrar, paginar, marcar como revisada o descartada, y borrar (queda auditado) |
| Bloqueos | CRUD: bloquear una IP a mano, desbloquear / volver a bloquear y eliminar (todo queda auditado) |
| Flujos | CRUD: crear un flujo a mano (pasa por los triggers), listar con filtros y borrar los que no son de una carga |
| Reglas | Ajustar umbrales, activar/desactivar y reevaluar un día |
| Catálogos | CRUD del catálogo de tipos de ataque y de los parámetros; la base rechaza lo que rompería los datos |
| Investigar IP | Riesgo, perfil, tráfico por etiqueta y alertas de una IP |
| Simulador en vivo | Lanzar un escaneo, fuerza bruta o flood y ver la alerta llegar por WebSocket |
| Pipeline | Diagrama de la arquitectura, cargas, rechazos y calidad de la detección |
| Auditoría | Quién cambió qué, con el antes y el después |

Las animaciones están limitadas (30–45 fps, se pausan si la pestaña no está visible o el mapa está fuera de pantalla,
y se apagan con "reducir movimiento"): medido, ~6 % del hilo principal y < 3 ms por cuadro.

## Resultados (datos sintéticos, semilla 42, 200 000 filas)

| Prueba | Resultado |
|---|---|
| Seed (`07_seed.sql`, 2017-07-03) | 19 045 flujos + 5 rechazados; 3 PORTSCAN · 3 FUERZA_BRUTA · 2 FLOOD (uno es un falso positivo, descartado); 198.51.100.23 y 198.51.100.77 bloqueadas + 1 bloqueo manual; F1 0,831 |
| Bronze → Silver | 211 255 → 211 042 filas (1 a cuarentena, 212 duplicados, 528 `Infinity`/`NaN` corregidos) |
| Carga con el procedimiento | 211 038 filas en ~3 s; 4 rechazadas con su motivo (puerto, duración, IP, etiqueta) |
| Alertas (día 2017-07-05) | 14 FLOOD · 10 FUERZA_BRUTA · 4 PORTSCAN; 172.16.0.1 bloqueada por reincidencia (se suman a las del seed) |
| Calidad de la detección (2017-07-05) | precisión 0,992 · exhaustividad 0,764 · F1 0,863 |
| Ingesta en vivo (simulador) | la alerta se crea exactamente en el flujo que cruza el umbral (50, 30, 200) y llega al navegador por WebSocket |
| Bloqueo en vivo | 3 alertas graves de la misma IP → bloqueo automático y aviso en la web |
| Permisos | los usuarios de la API reciben "permission denied" fuera de lo que les corresponde |
| Recuperación | si PostgreSQL se cae, Docker lo reinicia y los microservicios se reconectan sin errores |

Los falsos negativos son los ataques que las reglas no pueden ver por diseño (DDoS repartido entre varias IP, ataques
web de bajo volumen, bot). Ese hueco es el argumento para añadir un modelo de machine learning como segunda capa.

Pruebas anteriores con más volumen (1 M de filas, PostgreSQL nativo): carga en 13 s; los triggers por sentencia
cuestan ~6 % de la carga; los índices llevan una consulta por IP y hora de 91 ms a 2,5 ms; la purga de días es
instantánea por particiones.

## Lecciones de diseño (útiles para el informe)
- **Triggers por sentencia con tablas de transición** (`REFERENCING NEW TABLE`): examinan el lote completo de una vez.
  Un trigger de bloqueo *por fila* se disparaba 27 veces con el mismo efecto y llenaba la auditoría de ruido.
- **Índices después de la carga masiva**, no antes.
- **Una caché nunca es la verdad**: `svc-ingesta` recuerda qué particiones diarias ya creó y qué etiquetas existen; si
  la base se recrea, o el catálogo cambia desde la web, esa memoria miente ("no partition of relation flujos found for
  row", o rechazar una etiqueta recién creada). Ahora, ante esos casos, vuelve a leer la base y reintenta una vez.
- **Las protecciones van en la base, no en la web**: claves foráneas, `CHECK` y triggers de protección impiden borrar
  una etiqueta en uso, tocar los datos del sistema o guardar un `bloqueo_min_alertas` que no sea un entero (el trigger
  de respuesta lo convierte a número: un valor como "tres" haría fallar cada alerta).
- **Avisar solo de lo que cambia**: el aviso de bloqueos compara las filas antes y después (`OLD TABLE`); si no, vaciar
  el enlace a una alerta borrada aparecía en la web como "IP bloqueada".
- **nginx resuelve los nombres de los servicios en cada petición** (`resolver 127.0.0.11` + variables): si no, guarda la
  IP del arranque y, al recrear un microservicio, el gateway responde 502 hasta reiniciarlo.
- **Sin partición `DEFAULT`**: un dato fuera de rango falla con un error claro.
- **`COMMIT` dentro del procedimiento** (cada hora): un fallo a mitad no pierde el trabajo ya confirmado.
- **LISTEN necesita autocommit**: un `LISTEN` dentro de una transacción sin COMMIT no se registra y nunca llega
  ningún aviso. Además, `NOTIFY` se entrega solo al hacer COMMIT y solo a quien ya estaba escuchando.
- **Pools de conexiones con comprobación**: sin `check`, tras reiniciar PostgreSQL los servicios devolvían errores
  usando conexiones muertas.
- **psycopg2 ≥ 2.9**: `with conexion:` abre una transacción aunque haya autocommit, y un `CALL` cuyo cuerpo hace
  `COMMIT` falla. Por eso `04_cargar_postgres.py` abre y cierra la conexión a mano.
- **Spark 4 usa modo ANSI por defecto**: una conversión inválida aborta el trabajo. `comun.py` lo desactiva y fija la
  zona horaria en UTC.
- **`spark-submit` ignora `spark.jars.packages` puesto en el código** (la JVM ya arrancó): el driver JDBC se pasa con
  `--packages`.

## Cómo pasar al dataset real (CIC-IDS2017)
Copia los CSV de la versión *TrafficLabelling* (traen IP y marca de tiempo) a `data/raw/` y ejecuta el pipeline,
un `04_cargar_postgres.py --dia AAAA-MM-DD` por cada día (3 al 7 de julio de 2017). La capa **Silver** selecciona y
renombra las columnas:

| CSV original | `staging.flujos` |
|---|---|
| Flow ID · Source IP · Source Port · Destination IP · Destination Port · Protocol | `flow_id` · `src_ip` · `src_port` · `dst_ip` · `dst_port` · `protocol` |
| Timestamp | `ts` |
| Flow Duration | `duration_us` |
| Total Fwd Packets · Total Backward Packets | `fwd_pkts` · `bwd_pkts` |
| Total Length of Fwd Packets · Total Length of Bwd Packets | `fwd_bytes` · `bwd_bytes` |
| Flow Bytes/s · Flow Packets/s | `bytes_s` · `pkts_s` |
| SYN / RST / PSH / ACK Flag Count | `syn` · `rst` · `psh` · `ack` |
| Label | `etiqueta` |

## Estado y límites
- **Probado de punta a punta con Docker** (datos sintéticos en el formato crudo de CIC-IDS2017): pipeline de Spark,
  carga, triggers, microservicios, WebSocket y página web.
- **No probado con el dataset real**: los nombres de columna (diccionario `ALIAS` de `02_silver.py`) se escribieron
  según la documentación de CIC-IDS2017. Si un CSV difiere, `02_silver.py` falla con un mensaje que lista las columnas
  disponibles y basta con ajustar `ALIAS`. Con datos reales también habrá que afinar los umbrales.
- El data lake está en una carpeta local (`./data/lake`, Parquet). MinIO se retiró porque dejó de publicar imágenes
  públicas; pasar a un almacenamiento de objetos S3 requeriría configurar S3A en Spark.
- La base `airflow` está creada pero Airflow aún no orquesta el pipeline; los dashboards de Metabase están por hacer.
- Al leer el CSV, Spark avisa de `FileNotFoundException ... *.csv` y de la columna repetida `Fwd Header Length`;
  ambos avisos son inofensivos.
- CIC-IDS2017 tiene errores documentados y ataques generados en laboratorio: conviene mencionarlo en el informe.

## Siguientes pasos posibles
1. Probar con el CIC-IDS2017 real y afinar `ALIAS` y umbrales.
2. Airflow orquestando Bronze → Silver → Gold → carga → reevaluar → refrescar perfiles.
3. Dashboards de Metabase sobre las vistas `seg.v_*`.
4. Modelo de MLlib (Random Forest) comparado con las reglas.
