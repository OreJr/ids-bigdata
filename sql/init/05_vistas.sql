-- =====================================================================
--  VISTAS para la API de consulta y para Metabase.
--  Una vista es una consulta guardada con nombre: se lee como una tabla,
--  pero siempre muestra los datos actuales.
-- =====================================================================

-- Alertas por día y regla
CREATE OR REPLACE VIEW seg.v_alertas_diarias AS
SELECT ventana::date                                   AS dia,
       regla,
       max(severidad)                                  AS severidad,
       count(*)                                        AS alertas,
       count(DISTINCT src_ip)                          AS ips_origen,
       count(*) FILTER (WHERE estado = 'nueva')        AS nuevas,
       count(*) FILTER (WHERE estado = 'revisada')     AS revisadas,
       count(*) FILTER (WHERE estado = 'descartada')   AS descartadas
  FROM seg.alertas
 GROUP BY ventana::date, regla;

-- IPs de origen más peligrosas (según sus alertas)
CREATE OR REPLACE VIEW seg.v_top_ips AS
SELECT a.src_ip,
       count(*)                                              AS alertas,
       count(*) FILTER (WHERE a.severidad >= 3)              AS alertas_graves,
       max(a.severidad)                                      AS severidad_max,
       array_agg(DISTINCT a.regla ORDER BY a.regla)          AS reglas,
       min(a.ventana)                                        AS primera_alerta,
       max(a.ventana)                                        AS ultima_alerta,
       seg.fn_riesgo_ip(a.src_ip)                            AS riesgo,
       coalesce(b.activa, false)                             AS bloqueada
  FROM seg.alertas a
  LEFT JOIN seg.lista_bloqueo b ON b.ip = a.src_ip
 GROUP BY a.src_ip, b.activa;

-- Flujos por día y tipo de tráfico (etiqueta real del dataset)
CREATE OR REPLACE VIEW seg.v_ataques_por_dia AS
SELECT f.ts::date          AS dia,
       t.categoria,
       f.etiqueta,
       t.es_ataque,
       count(*)            AS flujos,
       count(DISTINCT f.src_ip) AS ips_origen,
       sum(coalesce(f.fwd_bytes, 0) + coalesce(f.bwd_bytes, 0)) AS bytes_total
  FROM core.flujos f
  JOIN ref.tipo_ataque t ON t.etiqueta = f.etiqueta
 GROUP BY f.ts::date, t.categoria, f.etiqueta, t.es_ataque;

-- Historial de cargas con duración y porcentaje de rechazo
CREATE OR REPLACE VIEW seg.v_cargas AS
SELECT c.id,
       c.dia,
       c.estado,
       c.filas_cargadas,
       c.filas_rechazadas,
       round(100.0 * c.filas_rechazadas / NULLIF(c.filas_cargadas + c.filas_rechazadas, 0), 3) AS pct_rechazo,
       c.inicio,
       c.fin,
       c.fin - c.inicio AS duracion
  FROM core.cargas c;
