/* Comunicación con el backend:
   - api(): peticiones HTTP a los microservicios a través del gateway (/api/...)
   - conectarWS(): conexión WebSocket permanente (con reconexión) a /ws
   - on()/emitir(): un pequeño "bus" de eventos para que cada vista se entere
     de lo que llega en vivo sin depender de las demás. */

export async function api(servicio, ruta, { metodo = "GET", cuerpo, params } = {}) {
  const url = new URL(`/api/${servicio}${ruta}`, location.origin);
  for (const [k, v] of Object.entries(params ?? {})) {
    if (v !== undefined && v !== null && v !== "") url.searchParams.set(k, v);
  }
  const resp = await fetch(url, {
    method: metodo,
    headers: cuerpo ? { "Content-Type": "application/json" } : {},
    body: cuerpo ? JSON.stringify(cuerpo) : undefined,
  });
  const datos = await resp.json().catch(() => null);
  if (!resp.ok) {
    const d = datos?.detail;
    const msg = typeof d === "string" ? d : Array.isArray(d) ? d.map((e) => e.msg).join("; ") : `Error ${resp.status}`;
    throw new Error(msg);
  }
  return datos;
}
export const consulta = (ruta, opciones) => api("consulta", ruta, opciones);
export const ingesta = (ruta, opciones) => api("ingesta", ruta, opciones);

// ---------------------------------------------------------------- bus de eventos
const oyentes = new Map();

export function on(evento, fn) {
  if (!oyentes.has(evento)) oyentes.set(evento, new Set());
  oyentes.get(evento).add(fn);
  return () => oyentes.get(evento).delete(fn);      // devuelve la función para darse de baja
}

export function emitir(evento, datos) {
  for (const fn of oyentes.get(evento) ?? []) {
    try { fn(datos); } catch (e) { console.error(e); }
  }
}

// ---------------------------------------------------------------- WebSocket
// Mensajes del notificador: {"canal": "alertas_nuevas" | "bloqueos" | "sistema", "datos": {...}}
export function conectarWS() {
  let intentos = 0;
  const abrir = () => {
    const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`);
    ws.onopen = () => { intentos = 0; emitir("ws:estado", true); };
    ws.onmessage = (e) => {
      const m = JSON.parse(e.data);
      emitir(m.canal, m.datos);
      emitir("evento", m);
    };
    ws.onclose = () => {
      emitir("ws:estado", false);
      // reintento con espera creciente: 1 s, 2 s, 4 s ... máx. 15 s
      setTimeout(abrir, Math.min(15000, 1000 * 2 ** intentos++));
    };
  };
  abrir();
}
