-- =====================================================================
--  EVENTOS EN TIEMPO REAL (LISTEN / NOTIFY)
--  Cuando aparecen alertas nuevas o cambia la lista de bloqueo, PostgreSQL
--  avisa por un "canal". El microservicio notificador hace LISTEN en esos
--  canales y reenvía cada aviso al navegador por WebSocket.
--
--  Importante: NOTIFY se entrega recién cuando la transacción hace COMMIT,
--  y solo a las sesiones que ya estaban escuchando (LISTEN confirmado) en
--  ese momento.  El cuerpo del aviso ("payload") admite < 8000 bytes, por
--  eso se envía un aviso por alerta y, si un lote es muy grande (carga
--  masiva), un único aviso de resumen.
--
--  Canales:
--    alertas_nuevas  {"tipo":"alerta", id, regla, src_ip, ...}
--                    {"tipo":"lote_alertas", cantidad, por_regla}
--    bloqueos        {"tipo":"bloqueo", operacion, ip, activa, origen, motivo, alertas, alerta_id}
--                    (operacion = INSERT | UPDATE | DELETE; en DELETE, activa = false)
-- =====================================================================

CREATE OR REPLACE FUNCTION seg.tg_alertas_notificar() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_n bigint;
  r   record;
BEGIN
  SELECT count(*) INTO v_n FROM nuevas;
  IF v_n = 0 THEN            -- p. ej. INSERT ... ON CONFLICT DO NOTHING que no insertó nada
    RETURN NULL;
  END IF;

  IF v_n <= 100 THEN
    FOR r IN SELECT * FROM nuevas ORDER BY id LOOP
      PERFORM pg_notify('alertas_nuevas', json_build_object(
        'tipo',      'alerta',
        'id',        r.id,
        'regla',     r.regla,
        'src_ip',    host(r.src_ip),
        'dst_ip',    host(r.dst_ip),
        'dst_port',  r.dst_port,
        'severidad', r.severidad,
        'flujos',    r.flujos,
        'ventana',   r.ventana,
        'detalle',   r.detalle,
        'creada_en', r.creada_en)::text);
    END LOOP;
  ELSE
    PERFORM pg_notify('alertas_nuevas', json_build_object(
      'tipo',      'lote_alertas',
      'cantidad',  v_n,
      'por_regla', (SELECT json_object_agg(regla, c)
                      FROM (SELECT regla, count(*) AS c FROM nuevas GROUP BY regla) x))::text);
  END IF;
  RETURN NULL;
END $$;

CREATE TRIGGER trg_alertas_notificar
  AFTER INSERT ON seg.alertas
  REFERENCING NEW TABLE AS nuevas
  FOR EACH STATEMENT EXECUTE FUNCTION seg.tg_alertas_notificar();


-- Lista de bloqueo: PostgreSQL no permite tablas de transición en un trigger
-- con varios eventos, así que hay un trigger para INSERT, otro para UPDATE y
-- otro para DELETE (borrado desde la API) que comparten la misma función.
CREATE OR REPLACE FUNCTION seg.tg_bloqueo_notificar() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  r record;
BEGIN
  -- En un UPDATE solo se avisa si cambió algo que se ve (activa o motivo). Así, vaciar alerta_id al
  -- borrar una alerta enlazada no aparece en la web como "IP bloqueada". "viejos" (las filas antes del
  -- cambio) solo existe en el trigger de UPDATE, por eso va en su propia rama.
  IF TG_OP = 'UPDATE' THEN
    FOR r IN SELECT c.* FROM cambios c JOIN viejos v USING (ip)
              WHERE (c.activa, c.motivo) IS DISTINCT FROM (v.activa, v.motivo) LOOP
      PERFORM pg_notify('bloqueos', json_build_object(
        'tipo', 'bloqueo', 'operacion', TG_OP, 'ip', host(r.ip), 'activa', r.activa, 'origen', r.origen,
        'motivo', r.motivo, 'alertas', r.alertas, 'alerta_id', r.alerta_id, 'desde', r.desde)::text);
    END LOOP;
    RETURN NULL;
  END IF;
  FOR r IN SELECT * FROM cambios LOOP
    PERFORM pg_notify('bloqueos', json_build_object(
      'tipo',      'bloqueo',
      'operacion', TG_OP,
      'ip',        host(r.ip),
      'activa',    r.activa AND TG_OP <> 'DELETE',
      'origen',    r.origen,
      'motivo',    r.motivo,
      'alertas',   r.alertas,
      'alerta_id', r.alerta_id,
      'desde',     r.desde)::text);
  END LOOP;                  -- con 0 filas el bucle no hace nada
  RETURN NULL;
END $$;

CREATE TRIGGER trg_bloqueo_notificar_ins
  AFTER INSERT ON seg.lista_bloqueo
  REFERENCING NEW TABLE AS cambios
  FOR EACH STATEMENT EXECUTE FUNCTION seg.tg_bloqueo_notificar();

CREATE TRIGGER trg_bloqueo_notificar_upd
  AFTER UPDATE ON seg.lista_bloqueo
  REFERENCING OLD TABLE AS viejos NEW TABLE AS cambios
  FOR EACH STATEMENT EXECUTE FUNCTION seg.tg_bloqueo_notificar();

CREATE TRIGGER trg_bloqueo_notificar_del
  AFTER DELETE ON seg.lista_bloqueo
  REFERENCING OLD TABLE AS cambios
  FOR EACH STATEMENT EXECUTE FUNCTION seg.tg_bloqueo_notificar();
