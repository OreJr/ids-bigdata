--  TRIGGERS

-- 1) Validación por fila (última defensa: protege también inserciones manuales)
CREATE OR REPLACE FUNCTION core.tg_flujos_validar() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.src_port NOT BETWEEN 0 AND 65535 OR NEW.dst_port NOT BETWEEN 0 AND 65535 THEN
    RAISE EXCEPTION 'Puerto fuera de rango (src=%, dst=%)', NEW.src_port, NEW.dst_port;
  END IF;
  IF NEW.duration_us < 0 THEN
    RAISE EXCEPTION 'Duración negativa: %', NEW.duration_us;
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER trg_flujos_validar
  BEFORE INSERT ON core.flujos
  FOR EACH ROW EXECUTE FUNCTION core.tg_flujos_validar();

-- 2) Detección por reglas, por SENTENCIA: examina todo el lote insertado de una vez
--    (con tablas de transición), en vez de disparar una función por cada fila.
--
--    Dos modos, elegidos con SQL dinámico según el tamaño del lote:
--    · Lote grande (> 5000 filas, carga masiva desde sp_cargar_dia): cuenta solo
--      sobre la tabla de transición "nuevos". Rápido y suficiente, porque el
--      procedimiento carga cada hora completa en una sola sentencia.
--    · Lote pequeño (ingesta en vivo, a menudo 1 fila por INSERT): con solo
--      "nuevos" nunca se llegaría al umbral (1 flujo < 50 puertos). Por eso
--      recuenta en core.flujos todos los flujos ya guardados de los pares
--      (minuto, IP de origen) que tocó este lote.
--    ON CONFLICT DO NOTHING evita repetir la alerta de un minuto ya detectado.
--
--    SECURITY DEFINER: el usuario de la API de ingesta no puede insertar alertas
--    él mismo; las crea este trigger con los permisos del dueño.
CREATE OR REPLACE FUNCTION seg.tg_flujos_reglas() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_filas  bigint;
  v_fuente text;
BEGIN
  SELECT count(*) INTO v_filas FROM nuevos;
  IF v_filas = 0 THEN
    RETURN NULL;
  END IF;

  IF v_filas > 5000 THEN
    v_fuente := 'nuevos';
  ELSE
    v_fuente := $q$(SELECT f.ts, f.src_ip, f.dst_ip, f.dst_port
                      FROM core.flujos f
                      JOIN (SELECT DISTINCT date_trunc('minute', ts) AS minuto, src_ip FROM nuevos) k
                        ON f.src_ip = k.src_ip
                       AND f.ts >= k.minuto AND f.ts < k.minuto + interval '1 minute')$q$;
  END IF;

  EXECUTE format($f$
    INSERT INTO seg.alertas (ventana, regla, src_ip, dst_ip, dst_port, severidad, flujos, detalle)
    SELECT date_trunc('minute', n.ts), r.codigo, n.src_ip, NULL, NULL, r.severidad, count(*),
           'puertos destino distintos: ' || count(DISTINCT n.dst_port)
      FROM %s n, ref.reglas r
     WHERE r.codigo = 'PORTSCAN' AND r.activa
     GROUP BY date_trunc('minute', n.ts), n.src_ip, r.codigo, r.severidad, r.umbral
    HAVING count(DISTINCT n.dst_port) >= r.umbral
    ON CONFLICT DO NOTHING $f$, v_fuente);

  EXECUTE format($f$
    INSERT INTO seg.alertas (ventana, regla, src_ip, dst_ip, dst_port, severidad, flujos, detalle)
    SELECT date_trunc('minute', n.ts), r.codigo, n.src_ip, NULL, NULL, r.severidad, count(*),
           'flujos hacia 21/22: ' || count(*)
      FROM %s n, ref.reglas r
     WHERE r.codigo = 'FUERZA_BRUTA' AND r.activa AND n.dst_port IN (21, 22)
     GROUP BY date_trunc('minute', n.ts), n.src_ip, r.codigo, r.severidad, r.umbral
    HAVING count(*) >= r.umbral
    ON CONFLICT DO NOTHING $f$, v_fuente);

  EXECUTE format($f$
    INSERT INTO seg.alertas (ventana, regla, src_ip, dst_ip, dst_port, severidad, flujos, detalle)
    SELECT date_trunc('minute', n.ts), r.codigo, n.src_ip, n.dst_ip, n.dst_port, r.severidad, count(*),
           'flujos al mismo destino: ' || count(*)
      FROM %s n, ref.reglas r
     WHERE r.codigo = 'FLOOD' AND r.activa
     GROUP BY date_trunc('minute', n.ts), n.src_ip, n.dst_ip, n.dst_port, r.codigo, r.severidad, r.umbral
    HAVING count(*) >= r.umbral
    ON CONFLICT DO NOTHING $f$, v_fuente);

  RETURN NULL;
END $$;

CREATE TRIGGER trg_flujos_reglas
  AFTER INSERT ON core.flujos
  REFERENCING NEW TABLE AS nuevos
  FOR EACH STATEMENT EXECUTE FUNCTION seg.tg_flujos_reglas();

-- 3) Respuesta automática, por SENTENCIA: las IP con alertas graves reincidentes entran a la lista de bloqueo.
--    (Una versión FOR EACH ROW se dispararía una vez por alerta con el mismo resultado y llenaría la auditoría.)
CREATE OR REPLACE FUNCTION seg.tg_alertas_respuesta() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  v_min integer := (SELECT valor::integer FROM ref.parametros WHERE clave = 'bloqueo_min_alertas');
BEGIN
  -- Las alertas descartadas (falsos positivos) no cuentan para el bloqueo.
  INSERT INTO seg.lista_bloqueo (ip, motivo, alertas, alerta_id)
  SELECT g.src_ip, format('Reincidencia: %s alertas graves', g.n), g.n, g.ultima
    FROM (SELECT a.src_ip, count(*) AS n, max(a.id) AS ultima
            FROM seg.alertas a
           WHERE a.severidad >= 3 AND a.estado <> 'descartada'
             AND a.src_ip IN (SELECT src_ip FROM nuevas WHERE severidad >= 3)
           GROUP BY a.src_ip) g
   WHERE g.n >= v_min
  -- Si ya estaba (bloqueo previo, automático o manual), se actualizan el recuento y la
  -- alerta enlazada; no se reactiva un bloqueo que un analista desactivó. En un bloqueo
  -- manual se conserva el motivo que escribió el analista.
  ON CONFLICT (ip) DO UPDATE
     SET alertas = EXCLUDED.alertas,
         motivo = CASE WHEN seg.lista_bloqueo.origen = 'manual' THEN seg.lista_bloqueo.motivo
                       ELSE EXCLUDED.motivo END,
         alerta_id = EXCLUDED.alerta_id
   WHERE seg.lista_bloqueo.alertas IS DISTINCT FROM EXCLUDED.alertas
      OR seg.lista_bloqueo.alerta_id IS NULL;
  RETURN NULL;
END $$;

CREATE TRIGGER trg_alertas_respuesta
  AFTER INSERT ON seg.alertas
  REFERENCING NEW TABLE AS nuevas
  FOR EACH STATEMENT EXECUTE FUNCTION seg.tg_alertas_respuesta();

-- 4) Una alerta ya gestionada no puede volver a "nueva"
CREATE OR REPLACE FUNCTION seg.tg_alertas_estado() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.estado <> 'nueva' AND NEW.estado = 'nueva' THEN
    RAISE EXCEPTION 'La alerta % ya fue gestionada (%); no puede volver a "nueva"', OLD.id, OLD.estado;
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER trg_alertas_estado
  BEFORE UPDATE OF estado ON seg.alertas
  FOR EACH ROW EXECUTE FUNCTION seg.tg_alertas_estado();

-- 5) Auditoría genérica de las tablas de configuración y de la lista de bloqueo.
--    SECURITY DEFINER: los microservicios no pueden escribir en seg.auditoria
--    (así nadie borra ni falsifica el rastro); la columna "usuario" guarda
--    session_user, el usuario real que se conectó.
CREATE OR REPLACE FUNCTION seg.tg_auditar() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  INSERT INTO seg.auditoria (tabla, operacion, antes, despues)
  VALUES (TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME, TG_OP,
          CASE WHEN TG_OP IN ('UPDATE', 'DELETE') THEN to_jsonb(OLD) END,
          CASE WHEN TG_OP IN ('INSERT', 'UPDATE') THEN to_jsonb(NEW) END);
  RETURN NULL;
END $$;

CREATE TRIGGER trg_auditar_reglas
  AFTER INSERT OR UPDATE OR DELETE ON ref.reglas
  FOR EACH ROW EXECUTE FUNCTION seg.tg_auditar();
CREATE TRIGGER trg_auditar_parametros
  AFTER INSERT OR UPDATE OR DELETE ON ref.parametros
  FOR EACH ROW EXECUTE FUNCTION seg.tg_auditar();
CREATE TRIGGER trg_auditar_bloqueo
  AFTER INSERT OR UPDATE OR DELETE ON seg.lista_bloqueo
  FOR EACH ROW EXECUTE FUNCTION seg.tg_auditar();
-- El catálogo de tipos de ataque también se edita desde la web (CRUD)
CREATE TRIGGER trg_auditar_tipo_ataque
  AFTER INSERT OR UPDATE OR DELETE ON ref.tipo_ataque
  FOR EACH ROW EXECUTE FUNCTION seg.tg_auditar();
-- Alertas borradas a mano por un analista desde la API. WHEN filtra por current_user: los
-- borrados masivos internos (sp_reevaluar_reglas, que corre como el dueño "ids", o la
-- limpieza de simulaciones de svc_ingesta) no llenan la auditoría de ruido.
CREATE TRIGGER trg_auditar_alertas
  AFTER DELETE ON seg.alertas
  FOR EACH ROW WHEN (current_user = 'svc_consulta') EXECUTE FUNCTION seg.tg_auditar();

-- 6) Protección de datos del sistema: filas de las que depende la lógica de la base y que
--    nadie debe borrar o cambiar (ni desde la API ni a mano). Función genérica: TG_ARGV[0] es
--    la columna clave y el resto, los valores protegidos.
CREATE OR REPLACE FUNCTION seg.tg_proteger() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  v_valor text := to_jsonb(OLD) ->> TG_ARGV[0];
BEGIN
  IF v_valor = ANY (TG_ARGV[1:]) THEN
    RAISE EXCEPTION '"%" es un dato del sistema: no se puede % (lo usa la lógica de la base)',
                    v_valor, CASE TG_OP WHEN 'DELETE' THEN 'borrar' ELSE 'modificar' END;
  END IF;
  RETURN CASE TG_OP WHEN 'DELETE' THEN OLD ELSE NEW END;
END $$;

-- BENIGN y DESCONOCIDA: las usan la ingesta en vivo y la tasa de detección
CREATE TRIGGER trg_proteger_tipo_ataque
  BEFORE UPDATE OR DELETE ON ref.tipo_ataque
  FOR EACH ROW EXECUTE FUNCTION seg.tg_proteger('etiqueta', 'BENIGN', 'DESCONOCIDA');
-- bloqueo_min_alertas: lo lee el trigger de respuesta (su valor sí se puede cambiar)
CREATE TRIGGER trg_proteger_parametros
  BEFORE DELETE ON ref.parametros
  FOR EACH ROW EXECUTE FUNCTION seg.tg_proteger('clave', 'bloqueo_min_alertas');
