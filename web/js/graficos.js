/* Gráficos sencillos hechos a mano (SVG/HTML), sin librerías externas.
   Las animaciones son de CSS (crecer barras, rellenar arcos). */
import { esc, fmtNum, COLOR } from "./util.js";

/**
 * Barras apiladas verticales.
 * grupos: [{x: "etiqueta eje", valores: {serie: n}}], series: [{clave, nombre, color}]
 */
export function barrasApiladas(cont, grupos, series, { alto = 220 } = {}) {
  if (!grupos.length) { cont.innerHTML = `<div class="vacio">Sin datos todavía</div>`; return; }
  const ancho = 640, izq = 36, abajo = 26, arriba = 10;
  const total = (g) => series.reduce((s, se) => s + (g.valores[se.clave] ?? 0), 0);
  const max = Math.max(1, ...grupos.map(total));
  const paso = (ancho - izq) / grupos.length;
  const anchoBarra = Math.max(4, Math.min(34, paso * 0.62));
  const y = (v) => arriba + (alto - arriba - abajo) * (1 - v / max);

  let svg = "";
  for (const f of [0, 0.5, 1]) {                               // líneas guía
    const v = Math.round(max * f);
    svg += `<line class="rejilla-linea" x1="${izq}" x2="${ancho}" y1="${y(v)}" y2="${y(v)}"/>
            <text class="eje" x="${izq - 8}" y="${y(v) + 3}" text-anchor="end">${fmtNum(v)}</text>`;
  }
  const cadaCuanto = Math.ceil(grupos.length / 10);
  grupos.forEach((g, i) => {
    const x = izq + paso * i + (paso - anchoBarra) / 2;
    let acumulado = 0;
    for (const se of series) {
      const v = g.valores[se.clave] ?? 0;
      if (!v) continue;
      const y1 = y(acumulado + v), y0 = y(acumulado);
      svg += `<rect class="barra" style="--i:${i}" x="${x}" y="${y1}" width="${anchoBarra}" height="${Math.max(1, y0 - y1)}"
                rx="2" fill="${se.color}"><title>${esc(g.x)} · ${esc(se.nombre)}: ${fmtNum(v)}</title></rect>`;
      acumulado += v;
    }
    if (i % cadaCuanto === 0) {
      svg += `<text class="eje" x="${x + anchoBarra / 2}" y="${alto - 8}" text-anchor="middle">${esc(g.etiqueta ?? g.x)}</text>`;
    }
  });
  cont.innerHTML = `<div class="grafico"><svg viewBox="0 0 ${ancho} ${alto}" role="img">${svg}</svg></div>
    <div class="leyenda">${series.map((s) => `<span><i style="background:${s.color}"></i>${esc(s.nombre)}</span>`).join("")}</div>`;
}

/** Barras horizontales: [{nombre, valor, color, detalle?}] */
export function barrasHorizontales(cont, filas, { maximo } = {}) {
  if (!filas.length) { cont.innerHTML = `<div class="vacio">Sin datos</div>`; return; }
  const max = maximo ?? Math.max(1, ...filas.map((f) => f.valor));
  cont.innerHTML = `<div class="barras-h">${filas.map((f, i) => `
    <div class="barra-h">
      <div class="fila"><span>${f.html ?? esc(f.nombre)}</span><span class="num">${f.detalle ?? fmtNum(f.valor)}</span></div>
      <div class="pista"><div class="relleno" style="--i:${i};width:${Math.max(0.5, (100 * f.valor) / max)}%;background:${f.color};box-shadow:0 0 10px ${f.color}55"></div></div>
    </div>`).join("")}</div>`;
}

/** Medidor circular de 270°. valor 0..max. Devuelve el HTML; llamar a animarMedidores() tras insertarlo. */
export function medidor(valor, { max = 100, texto, sub = "", color } = {}) {
  const r = 52, long = 2 * Math.PI * r * 0.75;
  const frac = Math.max(0, Math.min(1, (valor ?? 0) / max));
  const c = color ?? (frac >= 0.7 ? COLOR.rojo : frac >= 0.3 ? COLOR.coral : COLOR.azulClaro);
  return `<div class="medidor">
    <svg viewBox="0 0 120 120">
      <circle class="pista" cx="60" cy="60" r="${r}" stroke-dasharray="${long} 999"/>
      <circle class="arco" cx="60" cy="60" r="${r}" stroke="${c}" stroke-dasharray="${long} 999"
              stroke-dashoffset="${long}" data-objetivo="${long * (1 - frac)}" style="filter:drop-shadow(0 0 6px ${c}88)"/>
    </svg>
    <div class="centro"><b style="color:${c}">${esc(texto ?? fmtNum(valor))}</b><small>${esc(sub)}</small></div>
  </div>`;
}

/** Lanza la animación de los medidores recién insertados (de 0 a su valor). */
export function animarMedidores(raiz) {
  requestAnimationFrame(() => requestAnimationFrame(() => {
    raiz.querySelectorAll(".medidor .arco[data-objetivo]").forEach((a) => {
      a.style.strokeDashoffset = a.dataset.objetivo;
    });
  }));
}
