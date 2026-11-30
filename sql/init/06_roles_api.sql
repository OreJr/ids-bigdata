-- =====================================================================
--  ROLES DE LOS MICROSERVICIOS (principio de mínimo privilegio)
--  Cada microservicio entra a la base con su propio usuario y solo puede
--  hacer lo que necesita. Lo que requiere más permisos (crear particiones,
--  generar alertas, reevaluar reglas, auditar) lo hacen funciones
--  SECURITY DEFINER: se ejecutan con los permisos de su dueño ("ids"),
--  pero solo hacen esa tarea concreta.
--
--  Contraseñas de laboratorio: en producción irían en un gestor de secretos.
-- =====================================================================

CREATE ROLE svc_consulta LOGIN PASSWORD 'consulta_pass';
CREATE ROLE svc_ingesta  LOGIN PASSWORD 'ingesta_pass';
-- El notificador solo hace LISTEN: no necesita leer ni escribir ninguna tabla
CREATE ROLE svc_notificador LOGIN PASSWORD 'notificador_pass';

GRANT CONNECT ON DATABASE ids TO svc_consulta, svc_ingesta, svc_notificador;
GRANT USAGE ON SCHEMA ref, staging, core, seg TO svc_consulta, svc_ingesta;

-- Las funciones SECURITY DEFINER sensibles no deben quedar abiertas a todos (PUBLIC)
REVOKE EXECUTE ON FUNCTION core.fn_crear_particion(date)        FROM PUBLIC;
REVOKE EXECUTE ON PROCEDURE seg.sp_reevaluar_reglas(date)       FROM PUBLIC;
REVOKE EXECUTE ON PROCEDURE seg.sp_refrescar_perfiles()         FROM PUBLIC;

-- ---------------------------------------------------------------------
--  svc_consulta: lee todo y gestiona alertas, reglas y bloqueos (CRUD)
-- ---------------------------------------------------------------------
GRANT SELECT ON ALL TABLES IN SCHEMA ref, staging, core, seg TO svc_consulta;
GRANT UPDATE (estado)          ON seg.alertas       TO svc_consulta;
GRANT UPDATE (umbral, activa)  ON ref.reglas        TO svc_consulta;
-- CRUD de la lista de bloqueo: crear bloqueos manuales, editar motivo/estado y eliminarlos
GRANT INSERT (ip, motivo, origen) ON seg.lista_bloqueo TO svc_consulta;
GRANT UPDATE (activa, motivo)     ON seg.lista_bloqueo TO svc_consulta;
GRANT DELETE                      ON seg.lista_bloqueo TO svc_consulta;
-- CRUD del catálogo de tipos de ataque (la etiqueta, clave primaria, no se cambia)
GRANT INSERT, DELETE              ON ref.tipo_ataque   TO svc_consulta;
GRANT UPDATE (categoria, es_ataque) ON ref.tipo_ataque TO svc_consulta;
-- CRUD de parámetros (la clave no se cambia; bloqueo_min_alertas está protegido por trigger)
GRANT INSERT, DELETE              ON ref.parametros    TO svc_consulta;
GRANT UPDATE (valor)              ON ref.parametros    TO svc_consulta;
-- Borrar alertas (p. ej. falsos positivos); queda auditado por trg_auditar_alertas
GRANT DELETE                      ON seg.alertas       TO svc_consulta;
GRANT EXECUTE ON PROCEDURE seg.sp_reevaluar_reglas(date) TO svc_consulta;
GRANT EXECUTE ON PROCEDURE seg.sp_refrescar_perfiles()   TO svc_consulta;

-- ---------------------------------------------------------------------
--  svc_ingesta: recibe flujos en vivo
-- ---------------------------------------------------------------------
GRANT SELECT                 ON ref.tipo_ataque     TO svc_ingesta;
GRANT SELECT, INSERT, DELETE ON core.flujos         TO svc_ingesta;
GRANT SELECT, DELETE         ON seg.alertas         TO svc_ingesta;   -- limpiar simulaciones
GRANT SELECT, INSERT         ON staging.flujos      TO svc_ingesta;
GRANT SELECT                 ON staging.rechazados  TO svc_ingesta;
GRANT SELECT                 ON core.cargas         TO svc_ingesta;
GRANT EXECUTE ON FUNCTION core.fn_crear_particion(date) TO svc_ingesta;
