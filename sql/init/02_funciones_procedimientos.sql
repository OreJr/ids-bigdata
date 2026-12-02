--  FUNCIONES

-- Puntaje de riesgo de una IP (0 a 100): suma de severidades de sus alertas + recargo si está bloqueada.
-- Las alertas descartadas (falsos positivos) no suman.
CREATE OR REPLACE FUNCTION seg.fn_riesgo_ip(
  p_ip    inet,
  p_desde timestamp DEFAULT '-infinity',
  p_hasta timestamp DEFAULT 'infinity'
) RETURNS numeric
LANGUAGE sql STABLE AS $$
  SELECT LEAST(100,
           coalesce((SELECT sum(severidad) * 5
                       FROM seg.alertas
                      WHERE src_ip = p_ip AND ventana >= p_desde AND ventana < p_hasta
                        AND estado <> 'descartada'), 0)
         + CASE WHEN EXISTS (SELECT 1 FROM seg.lista_bloqueo WHERE ip = p_ip AND activa) THEN 20 ELSE 0 END
         )::numeric(5,1);
$$;

-- ¿La IP escaneó puertos en la ventana indicada? (usa el umbral configurado)
CREATE OR REPLACE FUNCTION seg.fn_es_portscan(
  p_ip      inet,
  p_desde   timestamp,
  p_ventana interval DEFAULT '1 minute'
) RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT count(DISTINCT dst_port) >= (SELECT umbral FROM ref.reglas WHERE codigo = 'PORTSCAN')
    FROM core.flujos
   WHERE src_ip = p_ip AND ts >= p_desde AND ts < p_desde + p_ventana;
$$;

-- Resumen de ataques etiquetados de un día
CREATE OR REPLACE FUNCTION seg.fn_resumen_ataques(p_fecha date)
RETURNS TABLE (categoria text, etiqueta text, flujos bigint, ips_origen bigint, bytes_total numeric)
LANGUAGE sql STABLE AS $$
  SELECT t.categoria, f.etiqueta, count(*), count(DISTINCT f.src_ip),
         sum(coalesce(f.fwd_bytes, 0) + coalesce(f.bwd_bytes, 0))::numeric
    FROM core.flujos f
    JOIN ref.tipo_ataque t ON t.etiqueta = f.etiqueta
   WHERE f.ts >= p_fecha AND f.ts < p_fecha + 1 AND t.es_ataque
   GROUP BY t.categoria, f.etiqueta
   ORDER BY 3 DESC;
$$;

-- Calidad de la detección: compara las alertas de las reglas con la etiqueta real.
-- Un flujo cuenta como "detectado" si su IP de origen tiene una alerta en ese minuto.
CREATE OR REPLACE FUNCTION seg.fn_tasa_deteccion(p_desde date, p_hasta date)
RETURNS TABLE (tp bigint, fp bigint, fn bigint, tn bigint,
               precision_ids numeric, exhaustividad numeric, f1 numeric)
LANGUAGE sql STABLE AS $$
  WITH base AS (
    SELECT t.es_ataque AS ataque, (a.src_ip IS NOT NULL) AS detectado
      FROM core.flujos f
      JOIN ref.tipo_ataque t ON t.etiqueta = f.etiqueta
      LEFT JOIN (SELECT DISTINCT src_ip, ventana FROM seg.alertas) a
             ON a.src_ip = f.src_ip AND a.ventana = date_trunc('minute', f.ts)
     WHERE f.ts >= p_desde AND f.ts < p_hasta + 1
       AND f.etiqueta <> 'DESCONOCIDA'     -- sin etiqueta real no se puede evaluar
  ), c AS (
    SELECT count(*) FILTER (WHERE ataque AND detectado)         AS tp,
           count(*) FILTER (WHERE NOT ataque AND detectado)     AS fp,
           count(*) FILTER (WHERE ataque AND NOT detectado)     AS fn,
           count(*) FILTER (WHERE NOT ataque AND NOT detectado) AS tn
      FROM base
  )
  SELECT tp, fp, fn, tn,
         round(tp::numeric / NULLIF(tp + fp, 0), 4),
         round(tp::numeric / NULLIF(tp + fn, 0), 4),
         round(2.0 * tp / NULLIF(2 * tp + fp + fn, 0), 4)
    FROM c;
$$;

--  PROCEDIMIENTOS

-- Carga un día desde staging hacia core, hora por hora, con COMMIT por lote.
-- Las filas inválidas van a staging.rechazados con el motivo.
CREATE OR REPLACE PROCEDURE core.sp_cargar_dia(p_fecha date, p_reemplazar boolean DEFAULT false)
LANGUAGE plpgsql AS $$
DECLARE
  v_carga  bigint;
  v_h0     timestamp;
  v_ok     bigint;
  v_rech   bigint;
  v_ok_t   bigint := 0;
  v_rech_t bigint := 0;
BEGIN
  PERFORM core.fn_crear_particion(p_fecha);

  IF EXISTS (SELECT 1 FROM core.flujos WHERE ts >= p_fecha AND ts < p_fecha + 1) THEN
    IF NOT p_reemplazar THEN
      RAISE EXCEPTION 'El día % ya está cargado (use p_reemplazar => true)', p_fecha;
    END IF;
    DELETE FROM seg.alertas WHERE ventana >= p_fecha AND ventana < p_fecha + 1;
    DELETE FROM core.flujos WHERE ts >= p_fecha AND ts < p_fecha + 1;
    DELETE FROM staging.rechazados WHERE ts >= p_fecha AND ts < p_fecha + 1;
    COMMIT;
  END IF;

  -- Registro de la carga: cada flujo cargado y cada fila rechazada apunta a él (carga_id)
  INSERT INTO core.cargas (dia) VALUES (p_fecha) RETURNING id INTO v_carga;

  -- Filas sin fecha: no pertenecen a ningún día
  WITH m AS (DELETE FROM staging.flujos WHERE ts IS NULL RETURNING *)
  INSERT INTO staging.rechazados
  SELECT m.*, 'timestamp nulo', now(), v_carga FROM m;
  GET DIAGNOSTICS v_rech_t = ROW_COUNT;
  COMMIT;

  FOR h IN 0..23 LOOP
    v_h0 := p_fecha + make_interval(hours => h);

    WITH lote AS (
      DELETE FROM staging.flujos s
       WHERE s.ts >= v_h0 AND s.ts < v_h0 + interval '1 hour'
      RETURNING s.*
    ), clasif AS (
      SELECT l.*,
             CASE WHEN l.src_ip IS NULL OR NOT pg_input_is_valid(l.src_ip, 'inet') THEN 'IP de origen inválida'
                  WHEN l.dst_ip IS NULL OR NOT pg_input_is_valid(l.dst_ip, 'inet') THEN 'IP de destino inválida'
                  WHEN l.src_port NOT BETWEEN 0 AND 65535
                    OR l.dst_port NOT BETWEEN 0 AND 65535                         THEN 'puerto fuera de rango'
                  WHEN l.duration_us < 0                                          THEN 'duración negativa'
                  WHEN t.etiqueta IS NULL                                         THEN 'etiqueta desconocida'
             END AS motivo
        FROM lote l
        LEFT JOIN ref.tipo_ataque t ON t.etiqueta = l.etiqueta
    ), rech AS (
      INSERT INTO staging.rechazados
      SELECT flow_id, src_ip, src_port, dst_ip, dst_port, protocol, ts, duration_us, fwd_pkts, bwd_pkts,
             fwd_bytes, bwd_bytes, bytes_s, pkts_s, syn, rst, psh, ack, etiqueta, motivo, now(), v_carga
        FROM clasif WHERE motivo IS NOT NULL
      RETURNING 1
    ), ok AS (
      INSERT INTO core.flujos (ts, flow_id, src_ip, src_port, dst_ip, dst_port, protocol, duration_us,
                               fwd_pkts, bwd_pkts, fwd_bytes, bwd_bytes, bytes_s, pkts_s,
                               syn, rst, psh, ack, etiqueta, carga_id)
      SELECT ts, flow_id, src_ip::inet, src_port, dst_ip::inet, dst_port, protocol, duration_us,
             fwd_pkts, bwd_pkts, fwd_bytes, bwd_bytes, bytes_s, pkts_s, syn, rst, psh, ack, etiqueta, v_carga
        FROM clasif WHERE motivo IS NULL
      RETURNING 1
    )
    SELECT (SELECT count(*) FROM ok), (SELECT count(*) FROM rech) INTO v_ok, v_rech;

    v_ok_t := v_ok_t + v_ok;
    v_rech_t := v_rech_t + v_rech;
    COMMIT;
  END LOOP;

  UPDATE core.cargas
     SET estado = 'ok', filas_cargadas = v_ok_t, filas_rechazadas = v_rech_t, fin = now()
   WHERE id = v_carga;
  COMMIT;
  RAISE NOTICE 'Día %: % filas cargadas, % rechazadas', p_fecha, v_ok_t, v_rech_t;
END $$;

-- Refresca el resumen por IP (la primera vez no puede ser CONCURRENTLY).
-- SECURITY DEFINER: solo el dueño de la vista puede refrescarla; la API de consulta la invoca.
CREATE OR REPLACE PROCEDURE seg.sp_refrescar_perfiles()
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF (SELECT ispopulated FROM pg_matviews WHERE schemaname = 'core' AND matviewname = 'mv_perfil_ip') THEN
    REFRESH MATERIALIZED VIEW CONCURRENTLY core.mv_perfil_ip;
  ELSE
    REFRESH MATERIALIZED VIEW core.mv_perfil_ip;
  END IF;
END $$;

-- Reevalúa las reglas de un día con los umbrales actuales (sin recargar los datos).
-- Calcula las alertas que corresponden según las reglas activas; borra las del día que ya no
-- corresponden e inserta las que faltan. Las que siguen siendo válidas no se tocan: conservan
-- su id y su estado (revisada o descartada), y los bloqueos siguen enlazados a ellas.
-- SECURITY DEFINER: la API de consulta no puede borrar ni insertar alertas directamente.
CREATE OR REPLACE PROCEDURE seg.sp_reevaluar_reglas(p_fecha date)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  WITH candidatas AS (
    SELECT date_trunc('minute', f.ts) AS ventana, r.codigo AS regla, f.src_ip,
           NULL::inet AS dst_ip, NULL::integer AS dst_port, r.severidad, count(*) AS flujos,
           'puertos destino distintos: ' || count(DISTINCT f.dst_port) AS detalle
      FROM core.flujos f, ref.reglas r
     WHERE r.codigo = 'PORTSCAN' AND r.activa AND f.ts >= p_fecha AND f.ts < p_fecha + 1
     GROUP BY date_trunc('minute', f.ts), f.src_ip, r.codigo, r.severidad, r.umbral
    HAVING count(DISTINCT f.dst_port) >= r.umbral
    UNION ALL
    SELECT date_trunc('minute', f.ts), r.codigo, f.src_ip, NULL, NULL, r.severidad, count(*),
           'flujos hacia 21/22: ' || count(*)
      FROM core.flujos f, ref.reglas r
     WHERE r.codigo = 'FUERZA_BRUTA' AND r.activa AND f.dst_port IN (21, 22)
       AND f.ts >= p_fecha AND f.ts < p_fecha + 1
     GROUP BY date_trunc('minute', f.ts), f.src_ip, r.codigo, r.severidad, r.umbral
    HAVING count(*) >= r.umbral
    UNION ALL
    SELECT date_trunc('minute', f.ts), r.codigo, f.src_ip, f.dst_ip, f.dst_port, r.severidad, count(*),
           'flujos al mismo destino: ' || count(*)
      FROM core.flujos f, ref.reglas r
     WHERE r.codigo = 'FLOOD' AND r.activa AND f.ts >= p_fecha AND f.ts < p_fecha + 1
     GROUP BY date_trunc('minute', f.ts), f.src_ip, f.dst_ip, f.dst_port, r.codigo, r.severidad, r.umbral
    HAVING count(*) >= r.umbral
  ),
  sobrantes AS (
    DELETE FROM seg.alertas a
     WHERE a.ventana >= p_fecha AND a.ventana < p_fecha + 1
       AND NOT EXISTS (SELECT 1 FROM candidatas c
                        WHERE c.regla = a.regla AND c.src_ip = a.src_ip AND c.ventana = a.ventana
                          AND c.dst_ip IS NOT DISTINCT FROM a.dst_ip
                          AND c.dst_port IS NOT DISTINCT FROM a.dst_port)
  )
  -- Las candidatas que ya existían chocan con uq_alertas y se ignoran: se conservan tal cual.
  INSERT INTO seg.alertas (ventana, regla, src_ip, dst_ip, dst_port, severidad, flujos, detalle)
  SELECT ventana, regla, src_ip, dst_ip, dst_port, severidad, flujos, detalle FROM candidatas
  ON CONFLICT DO NOTHING;
END $$;

-- Elimina las particiones (días) anteriores a una fecha
CREATE OR REPLACE PROCEDURE core.sp_purgar_particiones(p_antes_de date)
LANGUAGE plpgsql AS $$
DECLARE
  r record;
BEGIN
  FOR r IN
    SELECT c.relname
      FROM pg_inherits i
      JOIN pg_class c ON c.oid = i.inhrelid
      JOIN pg_class p ON p.oid = i.inhparent
      JOIN pg_namespace n ON n.oid = p.relnamespace
     WHERE n.nspname = 'core' AND p.relname = 'flujos'
       AND to_date(right(c.relname, 8), 'YYYYMMDD') < p_antes_de
  LOOP
    EXECUTE format('DROP TABLE core.%I', r.relname);
    RAISE NOTICE 'Partición eliminada: %', r.relname;
  END LOOP;
END $$;
