/* Pipeline: diagrama de la arquitectura, historial de cargas, rechazos y
   calidad de la detección (seg.fn_tasa_deteccion). */
import { consulta } from "../api.js";
import { barrasHorizontales, medidor, animarMedidores } from "../graficos.js";
import { esc, fmtDuracion, fmtFecha, fmtNum, toast, conCarga, COLOR } from "../util.js";

const caja = (x, y, titulo, sub, clase = "") => `
  <g class="caja ${clase}"><rect x="${x}" y="${y}" width="120" height="52"/>
    <text x="${x + 60}" y="${y + 23}">${titulo}</text><text class="s" x="${x + 60}" y="${y + 40}">${sub}</text></g>`;

const DIAGRAMA = `
<svg viewBox="0 -16 1000 346" role="img" aria-label="Arquitectura Lambda del IDS">
  <text class="capa" x="20" y="18">capa batch (Spark)</text>
  <text class="capa" x="310" y="134">capa de velocidad</text>
  <text class="capa" x="440" y="244">capa de servicio</text>
  <path class="flujo" d="M140 56 H165"/><path class="flujo" d="M285 56 H310"/><path class="flujo" d="M430 56 H455"/>
  <path class="flujo" d="M370 30 C370 6, 700 6, 700 30"/>
  <path class="flujo" d="M700 82 V140"/>
  <path class="flujo rapido" d="M430 166 H640"/>
  <path class="flujo rapido" d="M760 166 H840"/>
  <path class="flujo rapido" d="M900 192 V250"/>
  <path class="flujo rapido" d="M900 302 C900 326, 500 326, 500 302"/>
  <path class="flujo" d="M700 192 V250"/>
  <path class="flujo" d="M640 276 H560"/>
  <path class="flujo rapido" d="M470 250 C470 220, 370 225, 370 192"/>
  ${caja(20, 30, "CSV crudo", "CIC-IDS2017")}
  ${caja(165, 30, "Bronze", "Parquet tal cual", "bronce")}
  ${caja(310, 30, "Silver", "limpio y tipado", "plata")}
  ${caja(455, 30, "Gold", "agregados", "oro")}
  ${caja(640, 30, "staging", "JDBC · UNLOGGED", "pg")}
  ${caja(310, 140, "svc-ingesta", "flujos en vivo", "rojo")}
  ${caja(640, 140, "core.flujos", "particionada/día", "pg")}
  ${caja(840, 140, "seg.alertas", "triggers de reglas", "rojo")}
  ${caja(440, 250, "Página web", "este panel")}
  ${caja(640, 250, "svc-consulta", "API REST")}
  ${caja(840, 250, "svc-notificador", "NOTIFY → WebSocket", "rojo")}
  <text class="s eje" x="712" y="116" style="font:10px var(--mono);fill:var(--texto-3)">sp_cargar_dia</text>
  <text class="s eje" x="535" y="-2" text-anchor="middle" style="font:10px var(--mono);fill:var(--texto-3)">04_cargar_postgres (JDBC)</text>
</svg>`;

export async function montar(raiz) {
  const [cargas, rechazados] = await Promise.all([consulta("/cargas"), consulta("/rechazados")]);
  const dias = cargas.map((c) => c.dia).sort();

  raiz.innerHTML = `
    <article class="tarjeta diagrama" style="--i:0">
      <header class="cab"><h3 class="etiqueta">Arquitectura Lambda</h3>
        <span class="sub">azul: batch y consulta · rojo: camino en tiempo real</span></header>
      ${DIAGRAMA}
    </article>
    <div class="separador"></div>
    <section class="rejilla rejilla-2">
      <article class="tarjeta" style="--i:1">
        <header class="cab"><h3 class="etiqueta">Historial de cargas</h3><span class="sub">core.cargas · CALL core.sp_cargar_dia</span></header>
        <div class="tabla-cont"><table class="tabla">
          <thead><tr><th>Día</th><th>Estado</th><th class="num">Cargadas</th><th class="num">Rechazadas</th><th class="num">% rech.</th><th class="num">Duración</th></tr></thead>
          <tbody>${cargas.map((c) => `<tr><td class="mono">${esc(c.dia)}</td>
            <td><span class="chip ${c.estado === "ok" ? "revisada" : "nueva"}">${esc(c.estado)}</span></td>
            <td class="num">${fmtNum(c.filas_cargadas)}</td><td class="num">${fmtNum(c.filas_rechazadas)}</td>
            <td class="num">${fmtNum(c.pct_rechazo, 3)}</td><td class="num">${fmtDuracion(c.duracion)}</td></tr>`).join("")
            || '<tr><td colspan="6" class="vacio">Aún no hay cargas</td></tr>'}</tbody>
        </table></div>
      </article>
      <article class="tarjeta" style="--i:2">
        <header class="cab"><h3 class="etiqueta roja">Filas rechazadas</h3><span class="sub">staging.rechazados · por motivo</span></header>
        <p class="texto-ayuda">El procedimiento de carga no descarta en silencio: cada fila inválida queda guardada con su motivo.</p>
        <div id="rech"></div>
      </article>
      <article class="tarjeta ancho-total" style="--i:3">
        <header class="cab"><h3 class="etiqueta">Calidad de la detección</h3><span class="sub">seg.fn_tasa_deteccion(desde, hasta)</span></header>
        <p class="texto-ayuda">Compara las alertas de las reglas con la <b>etiqueta real</b> del dataset. Un flujo cuenta como
          "detectado" si su IP de origen tiene una alerta en ese minuto. <b>Precisión</b>: de lo que alertamos, cuánto era ataque.
          <b>Exhaustividad</b>: de los ataques reales, cuántos detectamos. <b>F1</b>: equilibrio de ambas.</p>
        <div class="filtros">
          <label class="campo"><span>Desde</span><input type="date" id="desde" value="${esc(dias[0] ?? "2017-07-05")}"></label>
          <label class="campo"><span>Hasta</span><input type="date" id="hasta" value="${esc(dias.at(-1) ?? "2017-07-05")}"></label>
          <button class="btn" id="calcular">Calcular</button>
        </div>
        <div id="calidad" class="rejilla rejilla-2" style="align-items:center"></div>
      </article>
    </section>`;

  barrasHorizontales(raiz.querySelector("#rech"), rechazados.map((r) => ({
    nombre: `${r.motivo}`, valor: r.filas, detalle: `${fmtNum(r.filas)} · ${esc(r.dia)}`, color: COLOR.coral,
  })));

  async function calcular(boton) {
    const params = { desde: raiz.querySelector("#desde").value, hasta: raiz.querySelector("#hasta").value };
    try {
      const d = await (boton ? conCarga(boton, consulta("/deteccion", { params })) : consulta("/deteccion", { params }));
      const pct = (v) => (v === null ? null : Number(v) * 100);
      raiz.querySelector("#calidad").innerHTML = `
        <div class="matriz">
          <span></span><span class="h">alertado</span><span class="h">no alertado</span>
          <span class="h">ataque<br>real</span>
          <div class="c ok"><b>${fmtNum(d.tp)}</b><small>verdaderos positivos</small></div>
          <div class="c mal"><b>${fmtNum(d.fn)}</b><small>falsos negativos</small></div>
          <span class="h">tráfico<br>normal</span>
          <div class="c mal"><b>${fmtNum(d.fp)}</b><small>falsos positivos</small></div>
          <div class="c ok"><b>${fmtNum(d.tn)}</b><small>verdaderos negativos</small></div>
        </div>
        <div class="medidores">
          ${medidor(pct(d.precision_ids), { texto: d.precision_ids === null ? "—" : `${fmtNum(pct(d.precision_ids), 1)}%`, sub: "precisión", color: COLOR.azulClaro })}
          ${medidor(pct(d.exhaustividad), { texto: d.exhaustividad === null ? "—" : `${fmtNum(pct(d.exhaustividad), 1)}%`, sub: "exhaustividad", color: COLOR.coral })}
          ${medidor(pct(d.f1), { texto: d.f1 === null ? "—" : `${fmtNum(pct(d.f1), 1)}%`, sub: "F1", color: COLOR.teal })}
        </div>`;
      animarMedidores(raiz.querySelector("#calidad"));
    } catch (err) { toast("No se pudo calcular", err.message, "error"); }
  }
  raiz.querySelector("#calcular").addEventListener("click", (e) => calcular(e.currentTarget));
  if (dias.length) await calcular();
}
