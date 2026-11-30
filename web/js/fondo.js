/* Fondo animado: una red de nodos que deriva despacio (estética de las
   imágenes de referencia). Cuidados de rendimiento:
   - cantidad de nodos según el tamaño de la ventana (36 a 80)
   - 30 cuadros por segundo como máximo y densidad de píxeles limitada a 1.5
   - sin sombras (shadowBlur es caro): el "brillo" es un segundo círculo translúcido
   - si el sistema pide menos movimiento, se dibuja una sola vez */
import { bucle, reducirMovimiento } from "./util.js";

const DIST = 150;                       // distancia máxima para unir dos nodos
const AZUL = [88, 166, 227], CELESTE = [143, 208, 245], CORAL = [240, 106, 90], ROJO = [214, 58, 44];

export function iniciarFondo(canvas) {
  const ctx = canvas.getContext("2d");
  let W = 0, H = 0, nodos = [], ondas = [];
  const raton = { x: -1e4, y: -1e4 };

  function crearNodo() {
    const r = Math.random();
    return {
      x: Math.random() * W, y: Math.random() * H,
      vx: (Math.random() - 0.5) * 0.18, vy: (Math.random() - 0.5) * 0.18,
      radio: 0.8 + Math.random() * 1.8,
      color: r < 0.08 ? ROJO : r < 0.16 ? CORAL : r < 0.55 ? CELESTE : AZUL,
      fase: Math.random() * Math.PI * 2,
      alerta: 0,                          // >0 mientras destella por una alerta en vivo
    };
  }

  function dimensionar() {
    const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    W = innerWidth; H = innerHeight;
    canvas.width = W * dpr; canvas.height = H * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const n = Math.round(Math.max(36, Math.min(80, (W * H) / 24000)));
    while (nodos.length < n) nodos.push(crearNodo());
    nodos.length = n;
  }

  function dibujar(t) {
    ctx.clearRect(0, 0, W, H);
    const d2max = DIST * DIST;

    // líneas entre nodos cercanos
    ctx.lineWidth = 0.7;
    for (let i = 0; i < nodos.length; i++) {
      const a = nodos[i];
      for (let j = i + 1; j < nodos.length; j++) {
        const b = nodos[j];
        const dx = a.x - b.x, dy = a.y - b.y, d2 = dx * dx + dy * dy;
        if (d2 > d2max) continue;
        const alfa = (1 - Math.sqrt(d2) / DIST) * 0.28;
        const c = a.color === ROJO || b.color === ROJO || a.alerta || b.alerta ? CORAL : AZUL;
        ctx.strokeStyle = `rgba(${c[0]},${c[1]},${c[2]},${alfa})`;
        ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
      }
      // el puntero del ratón también "conecta" con los nodos cercanos
      const dx = a.x - raton.x, dy = a.y - raton.y, d2 = dx * dx + dy * dy;
      if (d2 < d2max * 1.2) {
        ctx.strokeStyle = `rgba(143,208,245,${(1 - Math.sqrt(d2) / (DIST * 1.1)) * 0.35})`;
        ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(raton.x, raton.y); ctx.stroke();
      }
    }

    // nodos
    for (const n of nodos) {
      const parpadeo = 0.55 + 0.45 * Math.sin(t / 1400 + n.fase);
      const c = n.alerta > 0 ? ROJO : n.color;
      const r = n.radio * (n.alerta > 0 ? 1.8 : 1);
      ctx.fillStyle = `rgba(${c[0]},${c[1]},${c[2]},${0.12 * parpadeo})`;
      ctx.beginPath(); ctx.arc(n.x, n.y, r * 3.2, 0, 6.283); ctx.fill();
      ctx.fillStyle = `rgba(${c[0]},${c[1]},${c[2]},${0.5 + 0.5 * parpadeo})`;
      ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, 6.283); ctx.fill();
    }

    // ondas expansivas de alertas en vivo
    ondas = ondas.filter((o) => o.vida > 0);
    for (const o of ondas) {
      ctx.strokeStyle = `rgba(240,106,90,${o.vida * 0.6})`;
      ctx.lineWidth = 1.2;
      ctx.beginPath(); ctx.arc(o.x, o.y, (1 - o.vida) * 90 + 4, 0, 6.283); ctx.stroke();
    }
  }

  function mover(dt) {
    const f = dt / 33;
    for (const n of nodos) {
      n.x += n.vx * f; n.y += n.vy * f;
      if (n.x < -20) n.x = W + 20; else if (n.x > W + 20) n.x = -20;
      if (n.y < -20) n.y = H + 20; else if (n.y > H + 20) n.y = -20;
      if (n.alerta > 0) n.alerta = Math.max(0, n.alerta - dt / 2500);
    }
    for (const o of ondas) o.vida -= dt / 1600;
  }

  let temporizador;
  addEventListener("resize", () => { clearTimeout(temporizador); temporizador = setTimeout(() => { dimensionar(); dibujar(0); }, 150); });
  addEventListener("pointermove", (e) => { raton.x = e.clientX; raton.y = e.clientY; }, { passive: true });
  document.addEventListener("pointerleave", () => { raton.x = raton.y = -1e4; });

  dimensionar();
  if (reducirMovimiento) { dibujar(0); }
  else bucle((t, dt) => { mover(dt); dibujar(t); }, 30);

  // API pública: hacer destellar el fondo cuando llega una alerta
  return {
    pulso() {
      const n = nodos[Math.floor(Math.random() * nodos.length)];
      if (!n) return;
      n.alerta = 1;
      ondas.push({ x: n.x, y: n.y, vida: 1 });
      if (reducirMovimiento) dibujar(0);
    },
  };
}
