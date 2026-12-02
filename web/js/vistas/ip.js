/* Investigar IP: riesgo (seg.fn_riesgo_ip), perfil (core.mv_perfil_ip), tráfico y alertas. */
import { consulta, on } from "../api.js";
import { medidor, animarMedidores, barrasHorizontales } from "../graficos.js";
import { chipEstado, chipRegla, chipSev, enlaceIp, esc, fmtBytes, fmtFecha, fmtNum, toast, conCarga, COLOR } from "../util.js";

export async function montar(raiz, ip) {
  raiz.innerHTML = `
    <form class="buscador" id="buscar">
      <input type="text" name="ip" placeholder="IP a investigar, p. ej. 172.16.0.1" value="${esc(ip)}" autocomplete="off">
      <button class="btn" type="submit">Investigar</button>
    </form>
    <div id="contenido"></div>`;

  raiz.querySelector("#buscar").addEventListener("submit", (e) => {
    e.preventDefault();
    const v = new FormData(e.target).get("ip").trim();
    if (v) location.hash = `#/ip/${encodeURIComponent(v)}`;
  });
  const cont = raiz.querySelector("#contenido");

  if (!ip) {
    const top = await consulta("/ips/top", { params: { limite: 12 } });
    cont.innerHTML = `<article class="tarjeta">
      <header class="cab"><h3 class="etiqueta roja">Sugerencias</h3><span class="sub">IPs con más riesgo</span></header>
      <div class="sugerencias">${top.map((t) => `<a class="chip ${t.riesgo >= 70 ? "sev-4" : "sev-3"}" href="#/ip/${encodeURIComponent(t.src_ip)}">${esc(t.src_ip)} · ${fmtNum(t.riesgo)}</a>`).join("") || '<span class="vacio">No hay IPs con alertas</span>'}</div>
    </article>`;
    return;
  }

  async function cargar() {
    const d = await consulta(`/ips/${encodeURIComponent(ip)}`);
    const p = d.perfil;
    cont.innerHTML = `
      <section class="rejilla rejilla-2">
        <article class="tarjeta ${d.riesgo >= 70 ? "alerta-borde" : ""}" style="--i:0">
          <div class="ficha-ip">
            ${medidor(Number(d.riesgo), { sub: "riesgo" })}
            <div>
              <h2>${esc(d.ip)}</h2>
              <p class="texto-ayuda" style="margin-bottom:10px">Riesgo = suma de severidades de sus alertas no descartadas × 5, +20 si está bloqueada (máx. 100).</p>
              ${d.bloqueo
                ? `<p>${d.bloqueo.activa ? '<span class="chip sev-4">bloqueada</span>' : '<span class="chip">desbloqueada</span>'}
                     <span class="atenuado" style="font-size:13px"> ${esc(d.bloqueo.motivo)}</span></p>
                   <button class="btn ${d.bloqueo.activa ? "ok" : "peligro"}" id="conmutar" data-activa="${!d.bloqueo.activa}">
                     ${d.bloqueo.activa ? "Desbloquear" : "Volver a bloquear"}</button>`
                : '<p class="atenuado">No está en la lista de bloqueo.</p>'}
            </div>
          </div>
        </article>

        <article class="tarjeta" style="--i:1">
          <header class="cab"><h3 class="etiqueta">Perfil</h3><span class="sub">vista materializada core.mv_perfil_ip</span>
            <div class="acciones"><button class="btn mini" id="refrescar">Recalcular perfiles</button></div></header>
          ${p ? `<div class="estadisticas">
              <div class="estadistica"><small>Flujos</small><b>${fmtNum(p.flujos)}</b></div>
              <div class="estadistica"><small>Flujos de ataque</small><b class="rojo">${fmtNum(p.flujos_ataque)}</b></div>
              <div class="estadistica"><small>Bytes</small><b>${fmtBytes(p.bytes_total)}</b></div>
              <div class="estadistica"><small>Destinos</small><b>${fmtNum(p.destinos)}</b></div>
              <div class="estadistica"><small>Puertos distintos</small><b>${fmtNum(p.puertos_distintos)}</b></div>
              <div class="estadistica"><small>Activa</small><b style="font-size:13px">${esc(fmtFecha(p.primera_vez))}<br>${esc(fmtFecha(p.ultima_vez))}</b></div>
            </div>`
            : `<p class="texto-ayuda">${esc(d.perfil_nota ?? "Esta IP no tiene flujos en el perfil (puede que sus flujos sean posteriores al último recálculo).")}</p>`}
        </article>

        <article class="tarjeta" style="--i:2">
          <header class="cab"><h3 class="etiqueta">Tráfico por etiqueta</h3><span class="sub">core.flujos</span></header>
          <div id="trafico"></div>
        </article>

        <article class="tarjeta" style="--i:3">
          <header class="cab"><h3 class="etiqueta roja">Alertas</h3><span class="sub">${fmtNum(d.alertas.length)} (máx. 100)</span>
            <div class="acciones"><a class="btn mini" href="#/alertas">Ver todas</a></div></header>
          <div class="tabla-cont" style="max-height:340px;overflow:auto">
            <table class="tabla"><thead><tr><th>Minuto</th><th>Regla</th><th>Sev.</th><th>Destino</th><th>Estado</th></tr></thead>
              <tbody>${d.alertas.map((a) => `<tr><td class="mono">${esc(fmtFecha(a.ventana))}</td><td>${chipRegla(a.regla)}</td>
                <td>${chipSev(a.severidad)}</td><td class="mono">${a.dst_ip ? `${esc(a.dst_ip)}:${a.dst_port}` : "—"}</td>
                <td>${chipEstado(a.estado)}</td></tr>`).join("") || '<tr><td colspan="5" class="vacio">Sin alertas</td></tr>'}</tbody>
            </table>
          </div>
        </article>
      </section>`;

    barrasHorizontales(cont.querySelector("#trafico"), d.trafico_por_etiqueta.map((t) => ({
      nombre: t.etiqueta, valor: t.flujos,
      color: t.etiqueta === "BENIGN" ? COLOR.azul : t.etiqueta === "DESCONOCIDA" ? COLOR.texto3 : COLOR.coral,
    })));
    animarMedidores(cont);

    cont.querySelector("#refrescar").onclick = async (e) => {
      try {
        const r = await conCarga(e.currentTarget, consulta("/perfiles/refrescar", { metodo: "POST" }));
        toast("Perfiles recalculados", `${fmtNum(r.ips_con_perfil)} IPs`, "ok");
        await cargar();
      } catch (err) { toast("No se pudo recalcular", err.message, "error"); }
    };
    const conmutar = cont.querySelector("#conmutar");
    if (conmutar) conmutar.onclick = async () => {
      try {
        await conCarga(conmutar, consulta(`/bloqueos/${encodeURIComponent(d.ip)}`,
          { metodo: "PATCH", cuerpo: { activa: conmutar.dataset.activa === "true" } }));
        toast("Bloqueo actualizado", `${d.ip} · registrado en auditoría`, "ok");
        await cargar();
      } catch (err) { toast("No se pudo cambiar", err.message, "error"); }
    };
  }

  try { await cargar(); }
  catch (e) { cont.innerHTML = `<article class="tarjeta alerta-borde"><p class="texto-ayuda">${esc(e.message)}</p></article>`; return; }

  const a = on("alertas_nuevas", (x) => { if (x.src_ip === ip) cargar().catch(() => {}); });
  const b = on("bloqueos", (x) => { if (x.ip === ip) cargar().catch(() => {}); });
  return () => { a(); b(); };
}
