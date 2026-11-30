-- =====================================================================
--  ÍNDICES (se ejecutan DESPUÉS de la carga masiva, a propósito)
--  Crear índices antes de cargar millones de filas hace la carga más lenta;
--  en una partición por día, cada índice se crea sobre cada partición.
-- =====================================================================
CREATE INDEX IF NOT EXISTS idx_flujos_src_ts   ON core.flujos (src_ip, ts);
CREATE INDEX IF NOT EXISTS idx_flujos_etiqueta ON core.flujos (etiqueta) WHERE etiqueta <> 'BENIGN';
CREATE INDEX IF NOT EXISTS idx_flujos_ts_brin  ON core.flujos USING brin (ts);
ANALYZE core.flujos;
