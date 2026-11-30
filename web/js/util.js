/* Utilidades compartidas: formato, escape de HTML, animaciones y avisos. */

const nf = new Intl.NumberFormat("es-ES", { useGrouping: "always" });

export function fmtNum(n, decimales = 0) {
  if (n === null || n === undefined || Number.isNaN(Number(n))) return "—";
  return decimales
    ? Number(n).toLocaleString("es-ES", { minimumFractionDigits: decimales, maximumFractionDigits: decimales })
    : nf.format(Math.round(Number(n)));
}

export function fmtBytes(b) {
  if (b === null || b === undefined) return "—";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0, v = Number(b);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toLocaleString("es-ES", { maximumFractionDigits: 1 })} ${u[i]}`;
}

/** "2017-07-05T09:20:00" -> "2017-07-05 09:20" (todas las horas son UTC) */
export function fmtFecha(s, conSegundos = false) {
  if (!s) return "—";
  return String(s).replace("T", " ").slice(0, conSegundos ? 19 : 16);
}

export function fmtDuracion(seg) {
  if (seg === null || seg === undefined) return "—";
  return seg < 60 ? `${fmtNum(seg, 1)} s` : `${Math.floor(seg / 60)} min ${Math.round(seg % 60)} s`;
}

/** Escapa texto antes de meterlo en HTML (evita inyectar etiquetas). */
export function esc(v) {
  return String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

export const reducirMovimiento = matchMedia("(prefers-reduced-motion: reduce)").matches;

/** Anima un número desde su valor actual hasta `fin` (efecto contador). */
export function contar(el, fin, { decimales = 0, duracion = 900 } = {}) {
  if (!el) return;
  const desde = Number(el.dataset.valor ?? 0);
  el.dataset.valor = fin;
  if (reducirMovimiento || fin === null || fin === undefined) { el.textContent = fmtNum(fin, decimales); return; }
  const inicio = performance.now();
  const paso = (t) => {
    const p = Math.min(1, (t - inicio) / duracion);
    const e = 1 - (1 - p) ** 3;                         // desaceleración suave
    el.textContent = fmtNum(desde + (fin - desde) * e, decimales);
    if (p < 1) requestAnimationFrame(paso);
  };
  requestAnimationFrame(paso);
}

/**
 * Bucle de animación con límite de cuadros por segundo. requestAnimationFrame ya se
 * detiene solo cuando la pestaña está oculta. Devuelve una función para pararlo.
 */
export function bucle(dibujar, fps = 40) {
  const intervalo = 1000 / fps;
  let id, ultimo = 0;
  const paso = (t) => {
    id = requestAnimationFrame(paso);
    if (t - ultimo < intervalo) return;
    const dt = ultimo ? Math.min(100, t - ultimo) : intervalo;
    ultimo = t;
    dibujar(t, dt);
  };
  id = requestAnimationFrame(paso);
  return () => cancelAnimationFrame(id);
}

/** Prepara un canvas nítido en pantallas de alta densidad (limitado para no gastar de más). */
export function ajustarCanvas(canvas, maxDpr = 2) {
  const dpr = Math.min(window.devicePixelRatio || 1, maxDpr);
  const { width, height } = canvas.getBoundingClientRect();
  canvas.width = Math.max(1, Math.round(width * dpr));
  canvas.height = Math.max(1, Math.round(height * dpr));
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return { ctx, W: width, H: height };
}

/** Aviso flotante (esquina superior derecha). tipo: info | alerta | ok | error */
export function toast(titulo, texto = "", tipo = "info", ms = 5000) {
  const cont = document.getElementById("toasts");
  if (cont.children.length >= 4) cont.firstElementChild.remove();   // no acumular demasiados
  const t = document.createElement("div");
  t.className = `toast ${tipo}`;
  t.innerHTML = `<b>${esc(titulo)}</b>${texto ? `<span>${esc(texto)}</span>` : ""}`;
  cont.append(t);
  setTimeout(() => { t.classList.add("saliendo"); t.addEventListener("animationend", () => t.remove()); }, ms);
}

/** Pone un botón en estado "cargando" mientras dura la promesa. */
export async function conCarga(boton, promesa) {
  boton.classList.add("cargando");
  boton.disabled = true;
  try { return await promesa; } finally { boton.classList.remove("cargando"); boton.disabled = false; }
}

export const COLOR = {
  azul: "#58a6e3", azulClaro: "#8fd0f5", rojo: "#d63a2c", coral: "#f06a5a", salmon: "#f39b8b", teal: "#3fbfa8",
  texto3: "#5b6677",
};
export const COLOR_REGLA = { FLOOD: COLOR.rojo, FUERZA_BRUTA: COLOR.salmon, PORTSCAN: COLOR.azulClaro };
export const NOMBRE_REGLA = { FLOOD: "Flood", FUERZA_BRUTA: "Fuerza bruta", PORTSCAN: "Escaneo de puertos" };

export const chipSev = (s) => `<span class="chip sev-${s}">sev ${s}</span>`;
export const chipRegla = (r) => `<span class="chip regla-${esc(r)}">${esc(r)}</span>`;
export const chipEstado = (e) => `<span class="chip ${esc(e)}">${esc(e)}</span>`;
export const enlaceIp = (ip) => ip ? `<a class="mono" href="#/ip/${encodeURIComponent(ip)}">${esc(ip)}</a>` : "—";
