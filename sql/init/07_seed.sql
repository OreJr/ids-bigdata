-- =====================================================================
--  SEED · datos de prueba representativos (lunes 2017-07-03)
--
--  Se ejecuta solo, al crear la base por primera vez. Así el sistema tiene
--  datos desde el primer "docker compose up", sin necesidad de Spark.
--  No inserta las alertas ni los bloqueos a mano: carga flujos de red y deja
--  que la lógica de la base trabaje, igual que en producción:
--
--    staging.flujos ──CALL core.sp_cargar_dia──► core.flujos (+ rechazados)
--         trg_flujos_validar · trg_flujos_reglas ──► seg.alertas
--         trg_alertas_respuesta ──► seg.lista_bloqueo ──► seg.auditoria
--
--  Contenido (todo determinista gracias a setseed):
--    · 18 000 flujos normales (BENIGN) de 50 equipos de la red 192.168.10.0/24
--    · Escaneo de puertos  198.51.100.23  (3 minutos x 120 puertos)  -> 3 PORTSCAN   -> bloqueo
--    · Fuerza bruta        198.51.100.77  (FTP 2 min + SSH 1 min)    -> 3 FUERZA_BRUTA -> bloqueo
--    · DoS Hulk            198.51.100.150 (260 flujos en 1 minuto)   -> 1 FLOOD
--    · Falso positivo      192.168.10.25  (copia de seguridad a 445) -> 1 FLOOD (descartada)
--    · Ataques "lentos" que las reglas NO detectan (falsos negativos):
--      DoS slowloris 198.51.100.200 y Web Attack - XSS 198.51.100.99
--    · 5 filas inválidas -> staging.rechazados
--    · 1 bloqueo manual de ejemplo (CRUD) y 1 alerta revisada
--  Las IP 198.51.100.0/24 (TEST-NET-2) son de documentación: no existen en Internet.
-- =====================================================================

SELECT setseed(0.42);

-- ---------------------------------------------------------------------
--  1) Tráfico normal: 18 000 flujos entre las 08:00 y las 17:00
-- ---------------------------------------------------------------------
INSERT INTO staging.flujos (flow_id, src_ip, src_port, dst_ip, dst_port, protocol, ts, duration_us,
                            fwd_pkts, bwd_pkts, fwd_bytes, bwd_bytes, bytes_s, pkts_s,
                            syn, rst, psh, ack, etiqueta)
SELECT format('%s-%s-%s-%s-%s', src, dst, sport, dport, proto),
       src, sport, dst, dport, proto, ts, dur, fp, bp, fb, bb,
       round(((fb + bb) * 1e6 / greatest(dur, 1))::numeric, 2),
       round(((fp + bp) * 1e6 / greatest(dur, 1))::numeric, 2),
       CASE WHEN proto = 6 THEN 1 ELSE 0 END, 0, CASE WHEN proto = 6 THEN 1 ELSE 0 END,
       CASE WHEN proto = 6 THEN fp + bp - 1 ELSE 0 END,
       'BENIGN'
  FROM (SELECT '192.168.10.' || (10 + floor(a * 50))::int               AS src,
               CASE WHEN b < .45 THEN '172.217.' || (1 + floor(c * 30))::int || '.' || (1 + floor(d * 250))::int
                    WHEN b < .70 THEN '23.' || (10 + floor(c * 60))::int || '.' || (1 + floor(d * 250))::int || '.10'
                    WHEN b < .85 THEN '192.168.10.3'
                    ELSE '192.168.10.50' END                             AS dst,
               CASE WHEN b < .45 THEN 443 WHEN b < .70 THEN 80 WHEN b < .85 THEN 53
                    WHEN b < .96 THEN 80 ELSE 22 END                     AS dport,
               CASE WHEN b >= .70 AND b < .85 THEN 17 ELSE 6 END         AS proto,
               49152 + floor(e * 16000)::int                             AS sport,
               timestamp '2017-07-03 08:00' + (c * interval '9 hours')   AS ts,
               (500 + floor(power(d, 3) * 5e6))::bigint                  AS dur,
               (2 + floor(e * 20))::int                                  AS fp,
               (1 + floor(a * 25))::int                                  AS bp,
               (100 + floor(b * 4000))::bigint                           AS fb,
               (200 + floor(e * 60000))::bigint                          AS bb
          FROM (SELECT random() a, random() b, random() c, random() d, random() e
                  FROM generate_series(1, 18000)) r) x;

-- ---------------------------------------------------------------------
--  2) Ataques (con su etiqueta real de CIC-IDS2017)
-- ---------------------------------------------------------------------
-- Plantilla común: flujos cortos de 1-2 paquetes con SYN, como los de un ataque automatizado
CREATE TEMP TABLE ataque (src text, dst text, dport int, ts timestamp, etiqueta text);

-- Escaneo de puertos: 3 minutos seguidos, 120 puertos distintos por minuto (umbral 50)
INSERT INTO ataque
SELECT '198.51.100.23', '192.168.10.50', (1 + floor(random() * 65000))::int,   -- puerto al azar en cada fila
       m + (i * interval '450 milliseconds'), 'PortScan'
  FROM generate_series(timestamp '2017-07-03 10:15', timestamp '2017-07-03 10:17', interval '1 minute') m,
       generate_series(0, 119) i;

-- Fuerza bruta: FTP (21) dos minutos y SSH (22) uno, 40-45 intentos por minuto (umbral 30)
INSERT INTO ataque
SELECT '198.51.100.77', '192.168.10.50', 21, m + (i * interval '1.4 seconds'), 'FTP-Patator'
  FROM generate_series(timestamp '2017-07-03 11:00', timestamp '2017-07-03 11:01', interval '1 minute') m,
       generate_series(0, 39) i;
INSERT INTO ataque
SELECT '198.51.100.77', '192.168.10.50', 22, timestamp '2017-07-03 11:30' + (i * interval '1.3 seconds'), 'SSH-Patator'
  FROM generate_series(0, 44) i;

-- DoS Hulk: 260 peticiones HTTP al mismo servidor en un minuto (umbral FLOOD 200)
INSERT INTO ataque
SELECT '198.51.100.150', '192.168.10.50', 80, timestamp '2017-07-03 14:05' + (i * interval '220 milliseconds'), 'DoS Hulk'
  FROM generate_series(0, 259) i;

-- DoS slowloris: pocas conexiones muy largas repartidas en 30 minutos -> ninguna regla lo ve
INSERT INTO ataque
SELECT '198.51.100.200', '192.168.10.50', 80, timestamp '2017-07-03 15:00' + (i * interval '30 seconds'), 'DoS slowloris'
  FROM generate_series(0, 59) i;

-- XSS: 20 peticiones web espaciadas -> ninguna regla lo ve
INSERT INTO ataque
SELECT '198.51.100.99', '192.168.10.50', 80, timestamp '2017-07-03 16:10' + (i * interval '45 seconds'), 'Web Attack - XSS'
  FROM generate_series(0, 19) i;

-- Falso positivo: copia de seguridad legítima, 220 conexiones SMB en un minuto -> FLOOD
INSERT INTO ataque
SELECT '192.168.10.25', '192.168.10.3', 445, timestamp '2017-07-03 13:00' + (i * interval '250 milliseconds'), 'BENIGN'
  FROM generate_series(0, 219) i;

INSERT INTO staging.flujos (flow_id, src_ip, src_port, dst_ip, dst_port, protocol, ts, duration_us,
                            fwd_pkts, bwd_pkts, fwd_bytes, bwd_bytes, bytes_s, pkts_s,
                            syn, rst, psh, ack, etiqueta)
SELECT format('%s-%s-%s-%s-6', src, dst, sport, dport),
       src, sport, dst, dport, 6, ts, dur, 1 + (dur > 100000)::int, 1, 60, 60,
       round((120 * 1e6 / dur)::numeric, 2), round((2 * 1e6 / dur)::numeric, 2),
       1, CASE WHEN etiqueta = 'PortScan' THEN 1 ELSE 0 END, 0, 1, etiqueta
  FROM (SELECT a.*, 40000 + floor(random() * 20000)::int AS sport,
               CASE WHEN etiqueta = 'DoS slowloris' THEN 60000000 + floor(random() * 4e7)::bigint
                    ELSE 50 + floor(random() * 5000)::bigint END AS dur
          FROM ataque a) x;

-- ---------------------------------------------------------------------
--  3) Filas inválidas: el procedimiento las aparta con su motivo
-- ---------------------------------------------------------------------
INSERT INTO staging.flujos (src_ip, src_port, dst_ip, dst_port, protocol, ts, duration_us, etiqueta) VALUES
  ('10.0.0.999',     50000, '192.168.10.50', 80,    6, '2017-07-03 09:00:01', 1000, 'BENIGN'),     -- IP de origen inválida
  ('192.168.10.11',  50001, '192.168.10.50', 70000, 6, '2017-07-03 09:00:02', 1000, 'BENIGN'),     -- puerto fuera de rango
  ('192.168.10.12',  50002, '192.168.10.50', 443,   6, '2017-07-03 09:00:03', -5,   'BENIGN'),     -- duración negativa
  ('192.168.10.13',  50003, '192.168.10.50', 443,   6, '2017-07-03 09:00:04', 1000, 'Ransomware'), -- etiqueta desconocida
  ('192.168.10.14',  50004, '192.168.10.50', 443,   6, NULL,                  1000, 'BENIGN');     -- timestamp nulo

-- ---------------------------------------------------------------------
--  4) Carga con el procedimiento (lotes por hora con COMMIT): aquí se
--     disparan la validación, las reglas, la respuesta y la auditoría
-- ---------------------------------------------------------------------
CALL core.sp_cargar_dia('2017-07-03');

-- ---------------------------------------------------------------------
--  5) Gestión de ejemplo (como haría un analista desde la web)
-- ---------------------------------------------------------------------
-- El FLOOD de la copia de seguridad es un falso positivo: se descarta
UPDATE seg.alertas SET estado = 'descartada' WHERE src_ip = '192.168.10.25';
-- El escaneo ya se revisó
UPDATE seg.alertas SET estado = 'revisada'   WHERE src_ip = '198.51.100.23';
-- Bloqueo manual (el CRUD de la API hace lo mismo con POST /bloqueos)
INSERT INTO seg.lista_bloqueo (ip, motivo, origen)
VALUES ('198.51.100.66', 'IP en lista negra externa (ejemplo de bloqueo manual)', 'manual');

-- Perfil por IP (vista materializada)
CALL seg.sp_refrescar_perfiles();
