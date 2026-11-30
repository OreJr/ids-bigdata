/* Punto de entrada: enrutador por "hash" (#/panel, #/alertas, #/ip/1.2.3.4 ...),
   conexión en vivo y elementos globales (reloj, ticker, avisos, insignia). */
import { conectarWS, on } from "./api.js";
import { iniciarFondo } from "./fondo.js";
import { esc, toast, NOMBRE_REGLA } from "./util.js";

// Cada vista es un módulo con montar(contenedor, parametro) -> función de limpieza (opcional).
// Se cargan bajo demanda (import dinámico): solo se descarga lo que se visita.
const RUTAS = {
  panel:     ["Panel de monitoreo",      () => import("./vistas/panel.js")],
  alertas:   ["Alertas",                 () => import("./vistas/alertas.js")],
  bloqueos:  ["Lista de bloqueo",        () => import("./vistas/bloqueos.js")],
  flujos:    ["Flujos de red",           () => import("./vistas/flujos.js")],
  reglas:    ["Reglas de detección",     () => import("./vistas/reglas.js")],
  catalogos: ["Catálogos",               () => import("./vistas/catalogos.js")],
  ip:        ["Investigar IP",           () => import("./vistas/ip.js")],
  simulador: ["Simulador en vivo",       () => import("./vistas/simulador.js")],
  pipeline:  ["Pipeline y calidad",      () => import("./vistas/pipeline.js")],
  auditoria: ["Auditoría",               () => import("./vistas/auditoria.js")],
};

const vista = document.getElementById("vista");
const titulo = document.getElementById("titulo-vista");
let limpiarVista = null;
let turno = 0;            // evita que una vista lenta pinte encima de la siguiente

async function navegar() {
  const [, nombre = "panel", ...resto] = location.hash.split("/");
  const clave = RUTAS[nombre] ? nombre : "panel";
  const [tituloVista, cargar] = RUTAS[clave];
  const parametro = decodeURIComponent(resto.join("/"));

  document.querySelectorAll("#menu a").forEach((a) => a.classList.toggle("activa", a.dataset.ruta === clave));
  titulo.textContent = tituloVista;
  document.title = `${tituloVista} · IDS`;
  if (clave === "alertas") reiniciarInsignia();

  if (limpiarVista) { try { limpiarVista(); } catch (e) { console.error(e); } limpiarVista = null; }
  const mio = ++turno;
  const cont = document.createElement("div");      // contenedor nuevo por visita
  cont.innerHTML = `<div class="cargando-vista"><span></span>Cargando…</div>`;
  vista.replaceChildren(cont);
  scrollTo({ top: 0 });

  try {
    const modulo = await cargar();
    if (mio !== turno) return;
    const limpiar = await modulo.montar(cont, parametro);
    if (mio !== turno) { limpiar?.(); return; }
    limpiarVista = limpiar ?? null;
  } catch (e) {
    console.error(e);
    if (mio === turno) {
      cont.innerHTML = `<article class="tarjeta alerta-borde"><h3 class="etiqueta roja">No se pudo cargar</h3>
        <p class="texto-ayuda">${esc(e.message)}</p>
        <p class="texto-ayuda">¿Están levantados los microservicios? <code>docker compose ps</code></p></article>`;
    }
  }
}

// ---------------------------------------------------------------- elementos globales
const fondo = iniciarFondo(document.getElementById("fondo"));

const reloj = document.getElementById("reloj");
const tic = () => { reloj.textContent = new Date().toISOString().slice(11, 19) + " UTC"; };
tic(); setInterval(tic, 1000);

const estadoWs = document.getElementById("estado-ws");
on("ws:estado", (ok) => {
  estadoWs.className = `estado-ws ${ok ? "conectado" : "desconectado"}`;
  estadoWs.querySelector(".txt").textContent = ok ? "En vivo" : "Reconectando…";
});

const ticker = document.getElementById("ticker");
function alTicker(html) { ticker.innerHTML = `<span class="ticker-txt">${html}</span>`; }

const insignia = document.getElementById("insignia-alertas");
let pendientes = 0;
function reiniciarInsignia() { pendientes = 0; insignia.hidden = true; }

on("alertas_nuevas", (d) => {
  const hora = new Date().toISOString().slice(11, 19);
  if (d.tipo === "alerta") {
    fondo.pulso();
    alTicker(`${hora} · <span class="rojo">${esc(d.regla)}</span> desde ${esc(d.src_ip)} · ${esc(d.detalle ?? "")}`);
    toast(`Alerta ${NOMBRE_REGLA[d.regla] ?? d.regla}`, `${d.src_ip}${d.dst_port ? ` → ${d.dst_ip}:${d.dst_port}` : ""} · sev ${d.severidad}`, "alerta");
    pendientes += 1;
  } else if (d.tipo === "lote_alertas") {
    fondo.pulso(); fondo.pulso();
    alTicker(`${hora} · <span class="rojo">${d.cantidad} alertas</span> en una carga masiva`);
    toast("Lote de alertas", `${d.cantidad} alertas nuevas (carga batch)`, "alerta");
    pendientes += d.cantidad;
  }
  if (location.hash.startsWith("#/alertas")) pendientes = 0;
  insignia.hidden = pendientes === 0;
  insignia.textContent = pendientes > 99 ? "99+" : pendientes;
});

on("bloqueos", (d) => {
  const hora = new Date().toISOString().slice(11, 19);
  const como = d.origen === "manual" ? "a mano" : "automáticamente";
  if (d.operacion === "INSERT" && d.activa) {
    alTicker(`${hora} · IP <span class="rojo">${esc(d.ip)}</span> bloqueada ${como} · ${esc(d.motivo)}`);
    toast("IP bloqueada", `${d.ip} · ${d.motivo}`, "alerta", 7000);
  } else if (d.operacion === "DELETE") {
    alTicker(`${hora} · ${esc(d.ip)} eliminada de la lista de bloqueo`);
  } else if (d.operacion === "UPDATE") {
    alTicker(`${hora} · ${esc(d.ip)} ${d.activa ? "bloqueada" : "desbloqueada"} · ${esc(d.motivo)}`);
  }
});

window.addEventListener("hashchange", navegar);
conectarWS();
navegar();
