-- =====================================================================
--  Demostración de funciones, procedimientos y triggers
--  Ejecutar después de cargar un día:   CALL core.sp_cargar_dia('2017-07-05');
-- =====================================================================

-- 1) Alertas generadas por los triggers de reglas
SELECT regla, count(*) AS alertas, sum(flujos) AS flujos_cubiertos
FROM seg.alertas GROUP BY regla ORDER BY regla;

-- 2) Respuesta automática: IP bloqueadas y su historial de auditoría
SELECT * FROM seg.lista_bloqueo;
SELECT fecha, tabla, operacion, despues->>'motivo' AS motivo FROM seg.auditoria ORDER BY id;

-- 3) Resumen de ataques etiquetados del día
SELECT * FROM seg.fn_resumen_ataques('2017-07-05');

-- 4) Calidad de la detección: reglas frente a la etiqueta real
SELECT * FROM seg.fn_tasa_deteccion('2017-07-05', '2017-07-05');

-- 5) Riesgo por IP y detección puntual de escaneo
SELECT seg.fn_riesgo_ip('172.16.0.1')  AS riesgo_atacante,
       seg.fn_riesgo_ip('192.168.10.8') AS riesgo_monitoreo;
SELECT seg.fn_es_portscan('172.16.0.1', '2017-07-05 09:20') AS es_escaneo;

-- 6) Vista materializada: perfil por IP (se refresca con un procedimiento)
CALL seg.sp_refrescar_perfiles();
SELECT * FROM core.mv_perfil_ip ORDER BY flujos_ataque DESC, flujos DESC LIMIT 5;

-- 7) Afinar una regla y reevaluar sin recargar datos (el cambio queda auditado)
UPDATE ref.reglas SET umbral = 80 WHERE codigo = 'PORTSCAN';
CALL seg.sp_reevaluar_reglas('2017-07-05');
SELECT * FROM seg.fn_tasa_deteccion('2017-07-05', '2017-07-05');
SELECT tabla, operacion, antes->>'umbral' AS antes, despues->>'umbral' AS despues, usuario
FROM seg.auditoria WHERE tabla = 'ref.reglas';

-- 8) Filas rechazadas por el procedimiento de carga
SELECT motivo, count(*) FROM staging.rechazados GROUP BY motivo ORDER BY 2 DESC;

-- 9) Bitácora de cargas
SELECT * FROM core.cargas ORDER BY id;

-- 10) Los triggers de validación bloquean datos inválidos (cada uno debe dar ERROR)
--   UPDATE seg.alertas SET estado = 'revisada' WHERE id = (SELECT min(id) FROM seg.alertas);
--   UPDATE seg.alertas SET estado = 'nueva'    WHERE id = (SELECT min(id) FROM seg.alertas);
--   INSERT INTO core.flujos (ts, src_ip, dst_ip, dst_port, etiqueta)
--   VALUES ('2017-07-05 12:00', '10.0.0.1', '10.0.0.2', 70000, 'BENIGN');

-- 11) Rendimiento: poda de particiones e índices (ver sql/manual/04_indices.sql)
--   EXPLAIN (ANALYZE) SELECT count(*) FROM core.flujos
--    WHERE src_ip = '172.16.0.1' AND ts >= '2017-07-05 09:00' AND ts < '2017-07-05 10:00';

-- 12) Retención: eliminar días antiguos al instante
--   CALL core.sp_purgar_particiones('2017-07-06');
