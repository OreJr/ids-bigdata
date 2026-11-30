-- =====================================================================
--  Base de datos para Airflow (metadatos del orquestador).
--  Vive en el mismo servidor PostgreSQL pero separada de la base "ids".
--  Se ejecuta primero (00_) porque los demás scripts trabajan dentro de "ids".
-- =====================================================================
CREATE DATABASE airflow;
