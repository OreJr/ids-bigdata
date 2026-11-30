/* Panel de monitoreo: KPIs, mapa de amenazas, actividad en vivo y gráficos. */
import { consulta, on } from "../api.js";
import { MapaAmenazas } from "../mapa.js";
import { barrasApiladas, barrasHorizontales } from "../graficos.js";
import { contar, esc, fmtFecha, fmtNum, enlaceIp, COLOR, COLOR_REGLA, NOMBRE_REGLA } from "../util.js";

const kpi = (id, nombre, clase, i, detalle = "") => `
  <article class="tarjeta kpi ${clase}" style="--i:${i}">
    <span class="nombre">${nombre}</span>
    <span class="valor" id="${id}">0</span>
    <span class="detalle" id="${id}-det">${detalle}</span>
  </article>`;

function itemFeed(d, nuevo = false) {
  const li = document.createElement("li");
  if (d.tipo === "bloqueo") {
    li.className = `${d.activa ? "bloqueo" : "desbloqueo"} ${nuevo ? "nuevo" : ""}`;
    li.innerHTML = `<span class="bola"></span>
      <div><div class="linea1">${d.activa ? "IP bloqueada" : d.operacion === "DELETE" ? "IP eliminada de la lista" : "IP desbloqueada"}</div>
      <div class="linea2">${enlaceIp(d.ip)} · ${esc(d.motivo)}</div></div>
      <time>${new Date().toISOString().slice(11, 19)}</time>`;
    return li;
  }
  li.className = `sev-${d.severidad} ${nuevo ? "nuevo" : ""}`;
  li.innerHTML = `<span class="bola"></span>
    <div><div class="linea1">${esc(NOMBRE_REGLA[d.regla] ?? d.regla)}</div>
    <div class="linea2">${enlaceIp(d.src_ip)}${d.dst_port ? ` → ${esc(d.dst_ip)}:${d.dst_port}` : ""}</div>
    <div class="linea2 atenuado">${esc(d.detalle ?? "")}</div></div>
    <time title="minuto detectado (UTC)">${esc(fmtFecha(d.ventana).slice(5))}</time>`;
  return li;
}

export async function montar(raiz) {
  raiz.innerHTML = `
    <section class="kpis">
      ${kpi("k-flujos", "Flujos analizados", "azul", 0)}
      ${kpi("k-alertas", "Alertas", "rojo", 1)}
      ${kpi("k-nuevas", "Sin revisar", "rojo", 2)}
      ${kpi("k-bloq", "IPs bloqueadas", "rojo", 3)}
      ${kpi("k-f1", "F1 de las reglas", "teal", 4)}
    </section>

    <section class="rejilla rejilla-panel">
      <article class="tarjeta" style="--i:2">
        <header class="cab">
          <h3 class="etiqueta roja">Mapa de amenazas</h3>
          <span class="sub">origen → red protegida · en vivo</span>
          <div class="acciones"><a class="btn mini" href="#/simulador">Lanzar un ataque</a></div>
        </header>
        <div class="mapa-cont"><canvas id="mapa"></canvas><div class="tooltip" hidden></div></div>
        <footer class="leyenda">
          <span><i style="background:${COLOR.rojo}"></i>atacante sev 4</span>
          <span><i style="background:${COLOR.coral}"></i>atacante sev 3</span>
          <span><i style="background:${COLOR.azul}"></i>tráfico normal (ilustrativo)</span>
          <span><i class="anillo"></i>IP bloqueada</span>
          <span class="atenuado">tamaño = riesgo (fn_riesgo_ip)</span>
        </footer>
      </article>

      <article class="tarjeta" style="--i:3">
        <header class="cab"><h3 class="etiqueta">Actividad</h3><span class="sub">últimas alertas · en vivo</span></header>
        <ul class="feed" id="feed"></ul>
      </article>

      <article class="tarjeta" style="--i:4">
        <header class="cab"><h3 class="etiqueta roja">Alertas por hora</h3><span class="sub">por regla · UTC</span></header>
        <div id="g-horas"></div>
      </article>

      <article class="tarjeta" style="--i:5">
        <header class="cab"><h3 class="etiqueta">Composición del tráfico</h3><span class="sub">etiqueta real del dataset</span></header>
        <div id="g-trafico"></div>
      </article>

      <article class="tarjeta ancho-total" style="--i:6">
        <header class="cab"><h3 class="etiqueta roja">IPs más peligrosas</h3><span class="sub">vista seg.v_top_ips</span>
          <div class="acciones"><a class="btn mini" href="#/ip">Investigar</a></div></header>
        <div id="g-top"></div>
      </article>
    </section>`;

  const [panel, top, ataques, cargas, ultimas] = await Promise.all([
    consulta("/panel"),
    consulta("/ips/top", { params: { limite: 14 } }),
    consulta("/ataques-por-dia"),
    consulta("/cargas"),
    consulta("/alertas", { params: { tamano: 12 } }),
  ]);

  // ---- KPIs
  contar(raiz.querySelector("#k-flujos"), panel.flujos);
  contar(raiz.querySelector("#k-alertas"), panel.alertas);
  contar(raiz.querySelector("#k-nuevas"), panel.alertas_nuevas);
  contar(raiz.querySelector("#k-bloq"), panel.ips_bloqueadas);
  raiz.querySelector("#k-flujos-det").textContent = panel.ultima_carga ? `última carga ${fmtFecha(panel.ultima_carga)}` : "sin cargas";
  raiz.querySelector("#k-alertas-det").textContent = `${fmtNum(panel.alertas_graves)} graves (sev ≥ 3)`;
  raiz.querySelector("#k-nuevas-det").textContent = "estado = nueva";
  raiz.querySelector("#k-bloq-det").textContent = "respuesta automática";
  const dias = cargas.map((c) => c.dia).sort();
  if (dias.length) {
    consulta("/deteccion", { params: { desde: dias[0], hasta: dias.at(-1) } }).then((d) => {
      contar(raiz.querySelector("#k-f1"), d.f1 ?? 0, { decimales: 3 });
      raiz.querySelector("#k-f1-det").textContent = `precisión ${fmtNum(d.precision_ids, 3)} · exhaust. ${fmtNum(d.exhaustividad, 3)}`;
    }).catch(() => {});
  } else {
    raiz.querySelector("#k-f1").textContent = "—";
  }

  // ---- mapa
  const mapa = new MapaAmenazas(raiz.querySelector("#mapa"), raiz.querySelector(".tooltip"));
  mapa.cargar(top);

  // ---- actividad
  const feed = raiz.querySelector("#feed");
  if (!ultimas.datos.length) feed.innerHTML = `<li class="vacio">Sin alertas todavía</li>`;
  for (const a of ultimas.datos) feed.append(itemFeed(a));

  // ---- alertas por hora (últimas 24 horas con datos)
  const porHora = new Map();
  for (const f of panel.alertas_por_hora) {
    if (!porHora.has(f.hora)) porHora.set(f.hora, {});
    porHora.get(f.hora)[f.regla] = f.alertas;
  }
  const grupos = [...porHora.entries()].slice(-24).map(([hora, valores]) => ({
    x: fmtFecha(hora), etiqueta: fmtFecha(hora).slice(11, 13) + "h", valores,
  }));
  const series = Object.keys(COLOR_REGLA).map((r) => ({ clave: r, nombre: NOMBRE_REGLA[r], color: COLOR_REGLA[r] }));
  barrasApiladas(raiz.querySelector("#g-horas"), grupos, series);

  // ---- composición del tráfico
  const porEtiqueta = new Map();
  let normal = 0, ataque = 0, sinEtiqueta = 0;
  for (const f of ataques) {
    if (f.etiqueta === "DESCONOCIDA") sinEtiqueta += f.flujos;
    else if (f.es_ataque) { ataque += f.flujos; porEtiqueta.set(f.etiqueta, (porEtiqueta.get(f.etiqueta) ?? 0) + f.flujos); }
    else normal += f.flujos;
  }
  const total = normal + ataque + sinEtiqueta || 1;
  const contTrafico = raiz.querySelector("#g-trafico");
  contTrafico.innerHTML = `
    <div class="reparto">
      <span style="width:${(100 * normal) / total}%;background:${COLOR.azul}"></span>
      <span style="width:${(100 * ataque) / total}%;background:${COLOR.coral}"></span>
      <span style="width:${(100 * sinEtiqueta) / total}%;background:${COLOR.texto3}"></span>
    </div>
    <div class="reparto-ley">
      <span class="azul">normal ${fmtNum((100 * normal) / total, 1)} %</span>
      <span class="rojo">ataque ${fmtNum((100 * ataque) / total, 1)} %</span>
      ${sinEtiqueta ? `<span class="atenuado">en vivo ${fmtNum(sinEtiqueta)}</span>` : ""}
    </div>
    <div id="g-tipos"></div>`;
  barrasHorizontales(contTrafico.querySelector("#g-tipos"),
    [...porEtiqueta.entries()].sort((a, b) => b[1] - a[1]).map(([nombre, valor]) => ({ nombre, valor, color: COLOR.coral })));

  // ---- top IPs
  barrasHorizontales(raiz.querySelector("#g-top"), top.slice(0, 8).map((f) => ({
    html: `${enlaceIp(f.src_ip)} ${f.bloqueada ? '<span class="chip sev-3">bloqueada</span>' : ""}
           <span class="atenuado" style="font-size:12px"> ${f.reglas.map(esc).join(" · ")}</span>`,
    valor: Number(f.riesgo),
    detalle: `riesgo ${fmtNum(f.riesgo)} · ${fmtNum(f.alertas)} alertas`,
    color: Number(f.riesgo) >= 70 ? COLOR.rojo : Number(f.riesgo) >= 30 ? COLOR.coral : COLOR.azulClaro,
  })), { maximo: 100 });

  // ---- en vivo
  const latir = (id) => { const el = raiz.querySelector(id).closest(".kpi"); el.classList.remove("latido"); void el.offsetWidth; el.classList.add("latido"); };
  const sumar = (id, n) => { const el = raiz.querySelector(id); contar(el, Number(el.dataset.valor ?? 0) + n, { duracion: 500 }); latir(id); };

  const bajaA = on("alertas_nuevas", (d) => {
    if (d.tipo === "alerta") {
      mapa.alerta(d);
      feed.querySelector(".vacio")?.remove();
      feed.prepend(itemFeed(d, true));
      while (feed.children.length > 30) feed.lastElementChild.remove();
      sumar("#k-alertas", 1); sumar("#k-nuevas", 1);
    } else if (d.tipo === "lote_alertas") {
      sumar("#k-alertas", d.cantidad); sumar("#k-nuevas", d.cantidad);
    }
  });
  const bajaB = on("bloqueos", (d) => {
    mapa.bloqueo(d);
    if (d.operacion) {
      consulta("/panel").then((p) => contar(raiz.querySelector("#k-bloq"), p.ips_bloqueadas)).catch(() => {});
    }
    if (d.operacion === "INSERT" || !d.activa) feed.prepend(itemFeed(d, true));
  });
  // los flujos en vivo no avisan uno a uno: se actualiza el contador cada 10 s
  const intervalo = setInterval(() => {
    consulta("/panel").then((p) => {
      const el = raiz.querySelector("#k-flujos");
      if (Number(el.dataset.valor) !== p.flujos) contar(el, p.flujos, { duracion: 600 });
    }).catch(() => {});
  }, 10000);

  return () => { mapa.destruir(); bajaA(); bajaB(); clearInterval(intervalo); };
}
