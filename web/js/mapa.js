/* Mapa de amenazas (pieza central del panel), inspirado en la imagen de referencia:
   - un arco de nodos a la izquierda = IPs de origen (rojo/coral = atacantes reales
     de seg.v_top_ips; azul = tráfico normal, ilustrativo)
   - curvas punteadas y onduladas que llevan a la red protegida (derecha)
   - "paquetes" que viajan por las curvas; más paquetes cuanto mayor es el riesgo
   - en vivo: una alerta hace destellar su nodo (o crea uno nuevo) y lanza una ráfaga;
     un bloqueo dibuja un doble anillo alrededor del nodo.
   Rendimiento: ≤ 40 fps, se pausa si el mapa no está a la vista, máx. 160 partículas. */
import { ajustarCanvas, bucle, reducirMovimiento, esc, fmtNum } from "./util.js";

const RANURAS = 28;                 // posiciones del arco
const MAX_PARTICULAS = 160;
const RGB = {
  rojo: "214,58,44", coral: "240,106,90", salmon: "243,155,139",
  azul: "88,166,227", celeste: "143,208,245", teal: "63,191,168",
};
const colorSev = (sev) => (sev >= 4 ? RGB.rojo : sev >= 3 ? RGB.coral : RGB.salmon);

function bezier(p0, p1, p2, p3, t) {
  const u = 1 - t, a = u * u * u, b = 3 * u * u * t, c = 3 * u * t * t, d = t * t * t;
  return { x: a * p0.x + b * p1.x + c * p2.x + d * p3.x, y: a * p0.y + b * p1.y + c * p2.y + d * p3.y };
}

export class MapaAmenazas {
  constructor(canvas, tooltip) {
    this.canvas = canvas;
    this.tooltip = tooltip;
    this.nodos = [];
    this.particulas = [];
    this.ondas = [];
    this.radios = Array.from({ length: 44 }, (_, i) => ({
      angulo: -1.25 + (2.5 * i) / 43 + (Math.random() - 0.5) * 0.04,
      largo: 0.45 + Math.random() * 0.55,
      color: Math.random() < 0.35 ? RGB.coral : Math.random() < 0.5 ? RGB.celeste : RGB.azul,
      fase: Math.random() * 6.28,
    }));
    this.visible = true;
    this.hover = null;
    this.t = 0;

    this.dimensionar();
    this.ro = new ResizeObserver(() => this.dimensionar());
    this.ro.observe(canvas);
    this.io = new IntersectionObserver(([e]) => { this.visible = e.isIntersecting; });
    this.io.observe(canvas);

    this._mover = (e) => this.alMover(e);
    this._salir = () => { this.hover = null; this.tooltip.hidden = true; canvas.style.cursor = ""; };
    this._clic = () => { if (this.hover?.ip) location.hash = `#/ip/${encodeURIComponent(this.hover.ip)}`; };
    canvas.addEventListener("pointermove", this._mover);
    canvas.addEventListener("pointerleave", this._salir);
    canvas.addEventListener("click", this._clic);

    this.parar = reducirMovimiento
      ? (() => {})
      : bucle((t, dt) => { if (!this.visible) return; this.t = t; this.actualizar(dt); this.dibujar(); }, 40);
  }

  // ------------------------------------------------------------ datos
  /** top: filas de /ips/top (src_ip, riesgo, severidad_max, alertas, bloqueada) */
  cargar(top) {
    const centro = (RANURAS - 1) / 2;
    // Los atacantes ocupan ranuras alternas (una sí, una no) empezando por el centro
    // del arco, para que sus etiquetas no se encimen; el resto es tráfico normal.
    const pares = [...Array(RANURAS).keys()].filter((k) => k % 2 === 0)
      .sort((a, b) => Math.abs(a - centro) - Math.abs(b - centro));
    const atacantes = top.slice(0, pares.length);
    const ocupadas = new Map(atacantes.map((f, i) => [pares[i], f]));
    this.nodos = [...Array(RANURAS).keys()].map((ranura) => {
      const f = ocupadas.get(ranura);
      return f
        ? this.nodoAtacante(ranura, f.src_ip, f.severidad_max, Number(f.riesgo), f.alertas, f.bloqueada)
        : this.nodoNormal(ranura);
    });
    this.reubicar();
    if (reducirMovimiento) this.dibujar();
  }

  nodoAtacante(ranura, ip, sev, riesgo, alertas, bloqueada) {
    return { ranura, ip, ataque: true, sev, riesgo, alertas, bloqueada, r: 4.5 + (riesgo / 100) * 6.5,
             fase: Math.random() * 6.28, aparicion: 1, pulso: 0 };
  }

  nodoNormal(ranura) {
    return { ranura, ataque: false, r: 1.8 + Math.random() * 2.4, color: Math.random() < 0.5 ? RGB.celeste : RGB.azul,
             fase: Math.random() * 6.28, aparicion: 1, pulso: 0 };
  }

  /** Alerta en vivo (mensaje del canal alertas_nuevas). */
  alerta(d) {
    let n = this.nodos.find((x) => x.ip === d.src_ip);
    if (!n) {
      // ocupa la ranura "normal" más cercana al centro
      const centro = (RANURAS - 1) / 2;
      const libre = this.nodos.filter((x) => !x.ataque && x.ranura % 2 === 0)
        .sort((a, b) => Math.abs(a.ranura - centro) - Math.abs(b.ranura - centro))[0]
        ?? this.nodos.filter((x) => x.ataque).sort((a, b) => a.riesgo - b.riesgo)[0];
      if (!libre) return;
      Object.assign(libre, this.nodoAtacante(libre.ranura, d.src_ip, d.severidad, 0, 0, false), { aparicion: 0 });
      n = libre;
      this.reubicar();
    }
    n.sev = Math.max(n.sev ?? 0, d.severidad);
    n.alertas = (n.alertas ?? 0) + 1;
    n.riesgo = Math.min(100, (n.riesgo ?? 0) + d.severidad * 5);
    n.r = 4.5 + (n.riesgo / 100) * 6.5;
    n.pulso = 1;
    for (let i = 0; i < 16; i++) this.lanzar(n, 0.012 + Math.random() * 0.01, -i * 0.04);
    this.ondas.push({ vida: 1 });
  }

  /** Cambio en la lista de bloqueo (canal bloqueos). */
  bloqueo(d) {
    const n = this.nodos.find((x) => x.ip === d.ip);
    if (n) { n.bloqueada = d.activa; n.pulso = 1; }
  }

  destruir() {
    this.parar();
    this.ro.disconnect();
    this.io.disconnect();
    this.canvas.removeEventListener("pointermove", this._mover);
    this.canvas.removeEventListener("pointerleave", this._salir);
    this.canvas.removeEventListener("click", this._clic);
  }

  // ------------------------------------------------------------ geometría
  dimensionar() {
    const { ctx, W, H } = ajustarCanvas(this.canvas, 2);
    Object.assign(this, { ctx, W, H });
    this.hub = { x: W * 0.72, y: H * 0.5 };
    this.reubicar();
    if (reducirMovimiento) this.dibujar();
  }

  reubicar() {
    const { hub, W, H } = this;
    if (!hub) return;
    const apertura = 1.05;                                // ±60° alrededor de la izquierda
    const rx = hub.x - Math.max(130, W * 0.17);           // margen izquierdo para las etiquetas de IP
    const ry = (H / 2 - 24) / Math.sin(apertura);
    for (const n of this.nodos) {
      const th = Math.PI + ((n.ranura / (RANURAS - 1)) - 0.5) * 2 * apertura;
      n.x = hub.x + rx * Math.cos(th);
      n.y = hub.y + ry * Math.sin(th);
    }
  }

  /** Puntos de control de la curva de un nodo (ondulan con el tiempo). */
  curva(n, extra = 0) {
    const { hub } = this;
    const dx = hub.x - n.x, dy = hub.y - n.y, largo = Math.hypot(dx, dy) || 1;
    const px = -dy / largo, py = dx / largo;
    const amp = 22 + (n.ranura % 4) * 9;
    const w = Math.sin(this.t / 2600 + n.fase + extra) * amp;
    const fin = { x: hub.x - (dx / largo) * 30, y: hub.y - (dy / largo) * 30 };
    return [
      { x: n.x, y: n.y },
      { x: n.x + dx * 0.33 + px * w, y: n.y + dy * 0.33 + py * w },
      { x: n.x + dx * 0.68 - px * w * 0.9, y: n.y + dy * 0.68 - py * w * 0.9 },
      fin,
    ];
  }

  lanzar(n, velocidad, inicio = 0) {
    if (this.particulas.length >= MAX_PARTICULAS) return;
    this.particulas.push({ n, t: inicio, v: velocidad, tam: n.ataque ? 1.6 + Math.random() * 1.2 : 1.2 });
  }

  // ------------------------------------------------------------ animación
  actualizar(dt) {
    const f = dt / 25;
    for (const n of this.nodos) {
      const prob = n.ataque ? 0.012 + (n.riesgo / 100) * 0.05 : 0.004;
      if (Math.random() < prob * f) this.lanzar(n, (n.ataque ? 0.006 : 0.004) + Math.random() * 0.004);
      if (n.aparicion < 1) n.aparicion = Math.min(1, n.aparicion + dt / 700);
      if (n.pulso > 0) n.pulso = Math.max(0, n.pulso - dt / 1800);
    }
    for (const p of this.particulas) p.t += p.v * f;
    this.particulas = this.particulas.filter((p) => p.t < 1);
    for (const o of this.ondas) o.vida -= dt / 1400;
    this.ondas = this.ondas.filter((o) => o.vida > 0);
  }

  dibujar() {
    const { ctx, W, H, hub, t } = this;
    if (!ctx || !hub) return;
    ctx.clearRect(0, 0, W, H);

    // 1) estallido de la red protegida (destinos internos), a la derecha del núcleo
    const largoMax = Math.max(40, Math.min(W - hub.x - 18, H * 0.45));
    ctx.lineWidth = 0.7;
    for (const r of this.radios) {
      const a = r.angulo + Math.sin(t / 5000 + r.fase) * 0.02;
      const L = 36 + largoMax * r.largo;
      const x = hub.x + Math.cos(a) * L, y = hub.y + Math.sin(a) * L;
      ctx.strokeStyle = `rgba(${r.color},0.22)`;
      ctx.beginPath(); ctx.moveTo(hub.x + Math.cos(a) * 32, hub.y + Math.sin(a) * 32); ctx.lineTo(x, y); ctx.stroke();
      ctx.fillStyle = `rgba(${r.color},${0.45 + 0.35 * Math.sin(t / 900 + r.fase)})`;
      ctx.beginPath(); ctx.arc(x, y, 1.8, 0, 6.283); ctx.fill();
    }

    // 2) curvas origen -> red protegida
    for (const n of this.nodos) {
      const [p0, p1, p2, p3] = this.curva(n);
      const a = n.aparicion;
      ctx.setLineDash([1.3, 4.6]);
      ctx.lineDashOffset = -t / 45;
      ctx.lineWidth = n.ataque ? 1.1 : 0.8;
      ctx.strokeStyle = n.ataque ? `rgba(${colorSev(n.sev)},${0.55 * a})` : `rgba(${n.color},0.26)`;
      ctx.beginPath(); ctx.moveTo(p0.x, p0.y); ctx.bezierCurveTo(p1.x, p1.y, p2.x, p2.y, p3.x, p3.y); ctx.stroke();
      if (n.ataque && n.riesgo >= 40) {                     // hebra continua extra para los más peligrosos
        const [q0, q1, q2, q3] = this.curva(n, 1.9);
        ctx.setLineDash([]);
        ctx.lineWidth = 1;
        ctx.strokeStyle = `rgba(${colorSev(n.sev)},${0.2 * a})`;
        ctx.beginPath(); ctx.moveTo(q0.x, q0.y); ctx.bezierCurveTo(q1.x, q1.y, q2.x, q2.y, q3.x, q3.y); ctx.stroke();
      }
    }
    ctx.setLineDash([]);

    // 3) paquetes en tránsito
    for (const p of this.particulas) {
      const [p0, p1, p2, p3] = this.curva(p.n);
      const { x, y } = bezier(p0, p1, p2, p3, Math.max(0, p.t));
      if (p.t < 0) continue;
      const c = p.n.ataque ? colorSev(p.n.sev) : p.n.color;
      ctx.fillStyle = `rgba(${c},0.18)`;
      ctx.beginPath(); ctx.arc(x, y, p.tam * 3, 0, 6.283); ctx.fill();
      ctx.fillStyle = `rgba(${c},0.95)`;
      ctx.beginPath(); ctx.arc(x, y, p.tam, 0, 6.283); ctx.fill();
    }

    // 4) nodos de origen
    ctx.font = '11px "JetBrains Mono", monospace';
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    for (const n of this.nodos) {
      const s = n.aparicion;
      const c = n.ataque ? colorSev(n.sev) : n.color;
      const r = n.r * (0.4 + 0.6 * s) * (1 + n.pulso * 0.5);
      ctx.fillStyle = `rgba(${c},${n.ataque ? 0.2 : 0.12})`;
      ctx.beginPath(); ctx.arc(n.x, n.y, r * 2.3, 0, 6.283); ctx.fill();
      ctx.fillStyle = `rgba(${c},${n.ataque ? 1 : 0.75})`;
      ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, 6.283); ctx.fill();
      if (n.pulso > 0) {
        ctx.strokeStyle = `rgba(${RGB.coral},${n.pulso})`;
        ctx.lineWidth = 1.5;
        ctx.beginPath(); ctx.arc(n.x, n.y, r + (1 - n.pulso) * 28, 0, 6.283); ctx.stroke();
      }
      if (n.bloqueada) {                                    // doble anillo = IP bloqueada
        ctx.lineWidth = 1.2;
        ctx.strokeStyle = `rgba(${RGB.coral},0.9)`;
        ctx.beginPath(); ctx.arc(n.x, n.y, r + 5, 0, 6.283); ctx.stroke();
        ctx.strokeStyle = `rgba(${RGB.coral},0.4)`;
        ctx.beginPath(); ctx.arc(n.x, n.y, r + 9, 0, 6.283); ctx.stroke();
      }
      if (n.ataque) {
        ctx.fillStyle = n === this.hover ? "#ffffff" : `rgba(227,234,242,${0.75 * s})`;
        ctx.fillText(n.ip, n.x - r - (n.bloqueada ? 15 : 9), n.y);
      }
    }

    // 5) núcleo: la red protegida
    const giro = t / 4000;
    ctx.lineWidth = 1.2;
    ctx.setLineDash([3, 6]);
    ctx.strokeStyle = `rgba(${RGB.azul},0.75)`;
    ctx.beginPath(); ctx.arc(hub.x, hub.y, 30, giro, giro + 6.283); ctx.stroke();
    ctx.strokeStyle = `rgba(${RGB.coral},0.7)`;
    ctx.beginPath(); ctx.arc(hub.x, hub.y, 19, -giro * 1.6, -giro * 1.6 + 6.283); ctx.stroke();
    ctx.setLineDash([]);
    ctx.fillStyle = `rgba(${RGB.celeste},0.16)`;
    ctx.beginPath(); ctx.arc(hub.x, hub.y, 12, 0, 6.283); ctx.fill();
    ctx.fillStyle = `rgba(${RGB.celeste},1)`;
    ctx.beginPath(); ctx.arc(hub.x, hub.y, 6 + Math.sin(t / 600) * 0.8, 0, 6.283); ctx.fill();
    for (const o of this.ondas) {
      ctx.strokeStyle = `rgba(${RGB.rojo},${o.vida})`;
      ctx.lineWidth = 2;
      ctx.beginPath(); ctx.arc(hub.x, hub.y, 30 + (1 - o.vida) * 70, 0, 6.283); ctx.stroke();
    }
    ctx.textAlign = "center";
    ctx.fillStyle = "rgba(143,155,173,0.9)";
    ctx.font = '600 10px "JetBrains Mono", monospace';
    ctx.fillText("RED PROTEGIDA", hub.x, hub.y + 48);
    ctx.font = '10px "JetBrains Mono", monospace';
    ctx.fillStyle = "rgba(91,102,119,1)";
    ctx.fillText("192.168.10.0/24", hub.x, hub.y + 62);
  }

  // ------------------------------------------------------------ interacción
  alMover(e) {
    const rect = this.canvas.getBoundingClientRect();
    const x = e.clientX - rect.left, y = e.clientY - rect.top;
    let mejor = null, dmin = 16;
    for (const n of this.nodos) {
      if (!n.ataque) continue;
      const d = Math.hypot(n.x - x, n.y - y) - n.r;
      if (d < dmin) { dmin = d; mejor = n; }
    }
    this.hover = mejor;
    this.canvas.style.cursor = mejor ? "pointer" : "";
    if (!mejor) { this.tooltip.hidden = true; return; }
    this.tooltip.hidden = false;
    this.tooltip.style.left = `${mejor.x}px`;
    this.tooltip.style.top = `${mejor.y - mejor.r}px`;
    this.tooltip.innerHTML = `<b>${esc(mejor.ip)}</b><br>riesgo ${fmtNum(mejor.riesgo)} / 100 · ${fmtNum(mejor.alertas)} alertas
      ${mejor.bloqueada ? '<br><span class="rojo">bloqueada</span>' : ""}<br><span class="atenuado">clic para investigar</span>`;
    if (reducirMovimiento) this.dibujar();
  }
}
