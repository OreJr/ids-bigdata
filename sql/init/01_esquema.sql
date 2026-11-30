-- =====================================================================
--  IDS Big Data · Esquema (PostgreSQL 16)
--  Capas: ref (catálogos) · staging (entrada) · core (datos) · seg (seguridad)
-- =====================================================================
CREATE SCHEMA IF NOT EXISTS ref;
CREATE SCHEMA IF NOT EXISTS staging;
CREATE SCHEMA IF NOT EXISTS core;
CREATE SCHEMA IF NOT EXISTS seg;

-- ---------------------------------------------------------------------
--  ref: catálogos y parámetros (se auditan con triggers)
-- ---------------------------------------------------------------------
CREATE TABLE ref.tipo_ataque (
  etiqueta  text PRIMARY KEY,
  categoria text NOT NULL,
  es_ataque boolean NOT NULL
);
INSERT INTO ref.tipo_ataque (etiqueta, categoria, es_ataque) VALUES
  ('BENIGN',                     'Normal',         false),
  ('FTP-Patator',                'Fuerza bruta',   true),
  ('SSH-Patator',                'Fuerza bruta',   true),
  ('DoS Hulk',                   'DoS',            true),
  ('DoS GoldenEye',              'DoS',            true),
  ('DoS slowloris',              'DoS',            true),
  ('DoS Slowhttptest',           'DoS',            true),
  ('DDoS',                       'DDoS',           true),
  ('PortScan',                   'Escaneo',        true),
  ('Bot',                        'Botnet',         true),
  ('Infiltration',               'Infiltración',   true),
  ('Heartbleed',                 'Vulnerabilidad', true),
  ('Web Attack - Brute Force',   'Ataque web',     true),
  ('Web Attack - XSS',           'Ataque web',     true),
  ('Web Attack - Sql Injection', 'Ataque web',     true),
  -- Flujos en vivo que llegan sin etiqueta: no se sabe si son ataque.
  -- Se excluyen de la tasa de detección (no hay "verdad" con qué comparar).
  ('DESCONOCIDA',                'Sin etiqueta',   false);

CREATE TABLE ref.reglas (
  codigo      text PRIMARY KEY,
  descripcion text NOT NULL,
  umbral      integer  NOT NULL CHECK (umbral > 0),
  severidad   smallint NOT NULL CHECK (severidad BETWEEN 1 AND 4),
  activa      boolean  NOT NULL DEFAULT true
);
INSERT INTO ref.reglas (codigo, descripcion, umbral, severidad) VALUES
  ('PORTSCAN',     'Una IP contacta >= umbral puertos destino distintos en un minuto', 50, 3),
  ('FUERZA_BRUTA', 'Una IP abre >= umbral flujos hacia los puertos 21/22 en un minuto', 30, 3),
  ('FLOOD',        'Una IP abre >= umbral flujos hacia el mismo destino:puerto en un minuto', 200, 4);

CREATE TABLE ref.parametros (
  clave text PRIMARY KEY,
  valor text NOT NULL
);
INSERT INTO ref.parametros VALUES ('bloqueo_min_alertas', '3');

-- ---------------------------------------------------------------------
--  staging: entrada desde Spark (sin índices ni registro WAL: carga rápida)
-- ---------------------------------------------------------------------
CREATE UNLOGGED TABLE staging.flujos (
  flow_id     text,
  src_ip      text,
  src_port    integer,
  dst_ip      text,
  dst_port    integer,
  protocol    integer,
  ts          timestamp,
  duration_us bigint,
  fwd_pkts    integer,
  bwd_pkts    integer,
  fwd_bytes   bigint,
  bwd_bytes   bigint,
  bytes_s     double precision,
  pkts_s      double precision,
  syn         integer,
  rst         integer,
  psh         integer,
  ack         integer,
  etiqueta    text
);
CREATE TABLE staging.rechazados (
  LIKE staging.flujos,
  motivo       text NOT NULL,
  rechazado_en timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------
--  core: flujos de red, particionados por día
-- ---------------------------------------------------------------------
CREATE TABLE core.flujos (
  id          bigint GENERATED ALWAYS AS IDENTITY,
  ts          timestamp NOT NULL,
  flow_id     text,
  src_ip      inet NOT NULL,
  src_port    integer,
  dst_ip      inet NOT NULL,
  dst_port    integer,
  protocol    smallint,
  duration_us bigint,
  fwd_pkts    integer,
  bwd_pkts    integer,
  fwd_bytes   bigint,
  bwd_bytes   bigint,
  bytes_s     double precision,
  pkts_s      double precision,
  syn         integer,
  rst         integer,
  psh         integer,
  ack         integer,
  etiqueta    text NOT NULL REFERENCES ref.tipo_ataque (etiqueta),
  PRIMARY KEY (id, ts)
) PARTITION BY RANGE (ts);

-- SECURITY DEFINER: la API de ingesta la llama para crear la partición del día
-- actual sin tener ella permiso para crear tablas. Por eso valida el rango:
-- solo desde 2017 (dataset CIC-IDS2017) hasta mañana (flujos en vivo).
CREATE OR REPLACE FUNCTION core.fn_crear_particion(p_dia date) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_nombre text := format('flujos_%s', to_char(p_dia, 'YYYYMMDD'));
BEGIN
  IF p_dia IS NULL OR p_dia < date '2017-01-01' OR p_dia > current_date + 1 THEN
    RAISE EXCEPTION 'Fecha de partición fuera de rango: % (permitido: 2017-01-01 a %)',
                    p_dia, current_date + 1;
  END IF;
  EXECUTE format('CREATE TABLE IF NOT EXISTS core.%I PARTITION OF core.flujos FOR VALUES FROM (%L) TO (%L)',
                 v_nombre, p_dia, p_dia + 1);
  RETURN v_nombre;
END $$;

-- CIC-IDS2017 se capturó del lunes 3 al viernes 7 de julio de 2017
SELECT core.fn_crear_particion(d::date)
FROM generate_series('2017-07-03'::date, '2017-07-07'::date, interval '1 day') AS d;

CREATE TABLE core.cargas (
  id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  dia               date NOT NULL,
  estado            text NOT NULL DEFAULT 'en curso' CHECK (estado IN ('en curso', 'ok')),
  filas_cargadas    bigint NOT NULL DEFAULT 0,
  filas_rechazadas  bigint NOT NULL DEFAULT 0,
  inicio            timestamptz NOT NULL DEFAULT now(),
  fin               timestamptz
);

-- Resumen por IP de origen (vista materializada: se refresca con un procedimiento)
CREATE MATERIALIZED VIEW core.mv_perfil_ip AS
SELECT src_ip,
       count(*)                                             AS flujos,
       sum(coalesce(fwd_bytes, 0) + coalesce(bwd_bytes, 0)) AS bytes_total,
       count(DISTINCT dst_ip)                               AS destinos,
       count(DISTINCT dst_port)                             AS puertos_distintos,
       count(*) FILTER (WHERE etiqueta <> 'BENIGN')         AS flujos_ataque,
       min(ts) AS primera_vez,
       max(ts) AS ultima_vez
FROM core.flujos
GROUP BY src_ip
WITH NO DATA;
CREATE UNIQUE INDEX uq_mv_perfil_ip ON core.mv_perfil_ip (src_ip);

-- ---------------------------------------------------------------------
--  seg: alertas, respuesta automática y auditoría
-- ---------------------------------------------------------------------
CREATE TABLE seg.alertas (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  creada_en   timestamptz NOT NULL DEFAULT now(),
  ventana     timestamp NOT NULL,                       -- minuto detectado
  regla       text NOT NULL REFERENCES ref.reglas (codigo),
  src_ip      inet NOT NULL,
  dst_ip      inet,
  dst_port    integer,
  severidad   smallint NOT NULL,
  flujos      bigint NOT NULL,
  detalle     text,
  estado      text NOT NULL DEFAULT 'nueva' CHECK (estado IN ('nueva', 'revisada', 'descartada'))
);
-- Una misma alerta no se duplica si se reevalúa
CREATE UNIQUE INDEX uq_alertas ON seg.alertas
  (regla, src_ip, ventana, coalesce(dst_ip, '0.0.0.0'::inet), coalesce(dst_port, -1));
CREATE INDEX idx_alertas_src_ventana ON seg.alertas (src_ip, ventana);

CREATE TABLE seg.lista_bloqueo (
  ip      inet PRIMARY KEY,
  motivo  text NOT NULL,
  desde   timestamptz NOT NULL DEFAULT now(),
  activa  boolean NOT NULL DEFAULT true,
  alertas bigint NOT NULL DEFAULT 0
);

CREATE TABLE seg.auditoria (
  id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  fecha     timestamptz NOT NULL DEFAULT now(),
  -- session_user = el usuario que se conectó (p. ej. svc_consulta), aunque el
  -- cambio pase por una función SECURITY DEFINER cuyo dueño es "ids"
  usuario   text NOT NULL DEFAULT session_user,
  tabla     text NOT NULL,
  operacion text NOT NULL,
  antes     jsonb,
  despues   jsonb
);
