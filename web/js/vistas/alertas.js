/* Alertas: tabla filtrable y paginada; revisar, descartar o borrar cada alerta.
   Las alertas nuevas llegan en vivo y se insertan arriba (si no hay filtros). */
import { consulta, on } from "../api.js";
import { chipEstado, chipRegla, chipSev, conCarga, enlaceIp, esc, fmtFecha, fmtNum, toast, NOMBRE_REGLA } from "../util.js";

const TAMANO = 25;

function fila(a, nueva = false) {
  const tr = document.createElement("tr");
  tr.dataset.id = a.id;
  if (nueva) tr.className = "nuevo";
  const botones = ["revisada", "descartada"].filter((e) => e !== a.estado).map((e) =>
    `<button class="btn mini ${e === "revisada" ? "ok" : ""}" data-estado="${e}">${e === "revisada" ? "Revisar" : "Descartar"}</button>`).join(" ");
  tr.innerHTML = `
    <td class="mono atenuado">#${a.id}</td>
    <td class="mono">${esc(fmtFecha(a.ventana))}</td>
    <td>${chipRegla(a.regla)}</td>
    <td>${enlaceIp(a.src_ip)}</td>
    <td class="mono">${a.dst_ip ? `${esc(a.dst_ip)}:${a.dst_port}` : "—"}</td>
    <td>${chipSev(a.severidad)}</td>
    <td class="num">${fmtNum(a.flujos)}</td>
    <td class="atenuado" style="font-size:12.5px">${esc(a.detalle ?? "")}</td>
    <td>${chipEstado(a.estado)}</td>
    <td style="white-space:nowrap">${botones} <button class="btn mini peligro" data-eliminar title="Borrar la alerta (queda auditado)">Borrar</button></td>`;
  return tr;
}

export async function montar(raiz) {
  raiz.innerHTML = `
    <article class="tarjeta">
      <p class="texto-ayuda">Cada alerta la crea un <b>trigger</b> de PostgreSQL al insertar flujos que superan el umbral de una regla
        en un minuto. Marcarla como <i>revisada</i> o <i>descartada</i> es definitivo: un trigger impide que vuelva a "nueva".
        Una alerta descartada (falso positivo) no cuenta para el bloqueo automático ni para el riesgo de la IP.
        <i>Borrar</i> la elimina del todo (por ejemplo, un falso positivo) y queda en la auditoría.</p>
      <form class="filtros" id="filtros">
        <label class="campo"><span>Estado</span>
          <select name="estado"><option value="">todos</option><option>nueva</option><option>revisada</option><option>descartada</option></select></label>
        <label class="campo"><span>Regla</span>
          <select name="regla"><option value="">todas</option>${Object.keys(NOMBRE_REGLA).map((r) => `<option>${r}</option>`).join("")}</select></label>
        <label class="campo"><span>Severidad mín.</span>
          <select name="severidad_min"><option value="">cualquiera</option><option value="3">3+</option><option value="4">4</option></select></label>
        <label class="campo"><span>IP de origen</span><input type="text" name="src_ip" placeholder="p. ej. 172.16.0.1" size="16"></label>
        <button class="btn" type="submit">Filtrar</button>
        <button class="btn" type="reset">Limpiar</button>
      </form>
      <div id="aviso"></div>
      <div class="tabla-cont">
        <table class="tabla">
          <thead><tr><th>ID</th><th>Minuto (UTC)</th><th>Regla</th><th>Origen</th><th>Destino</th><th>Sev.</th>
            <th class="num">Flujos</th><th>Detalle</th><th>Estado</th><th></th></tr></thead>
          <tbody id="cuerpo"></tbody>
        </table>
      </div>
      <div class="paginacion">
        <span id="info"></span>
        <span><button class="btn mini" id="ant">← Anterior</button> <button class="btn mini" id="sig">Siguiente →</button></span>
      </div>
    </article>`;

  const form = raiz.querySelector("#filtros");
  const cuerpo = raiz.querySelector("#cuerpo");
  const aviso = raiz.querySelector("#aviso");
  let pagina = 1, total = 0, enVivo = 0;

  const filtros = () => Object.fromEntries(new FormData(form).entries());
  const hayFiltros = () => Object.values(filtros()).some((v) => v);

  async function cargar() {
    try {
      const r = await consulta("/alertas", { params: { ...filtros(), pagina, tamano: TAMANO } });
      total = r.total;
      cuerpo.replaceChildren(...r.datos.map((a) => fila(a)));
      if (!r.datos.length) cuerpo.innerHTML = `<tr><td colspan="10" class="vacio">No hay alertas con esos filtros</td></tr>`;
      const paginas = Math.max(1, Math.ceil(total / TAMANO));
      raiz.querySelector("#info").textContent = `${fmtNum(total)} alertas · página ${pagina} de ${paginas}`;
      raiz.querySelector("#ant").disabled = pagina <= 1;
      raiz.querySelector("#sig").disabled = pagina >= paginas;
      enVivo = 0; aviso.innerHTML = "";
    } catch (e) { toast("Error al cargar alertas", e.message, "error"); }
  }

  form.addEventListener("submit", (e) => { e.preventDefault(); pagina = 1; cargar(); });
  form.addEventListener("reset", () => setTimeout(() => { pagina = 1; cargar(); }));
  raiz.querySelector("#ant").onclick = () => { pagina--; cargar(); };
  raiz.querySelector("#sig").onclick = () => { pagina++; cargar(); };

  cuerpo.addEventListener("click", async (e) => {
    const borrar = e.target.closest("button[data-eliminar]");
    if (borrar) {
      const id = borrar.closest("tr").dataset.id;
      if (!confirm(`¿Borrar la alerta #${id}? Queda registrado en la auditoría.`)) return;
      try {
        const r = await conCarga(borrar, consulta(`/alertas/${id}`, { metodo: "DELETE" }));
        toast("Alerta borrada", r.nota, "ok", 7000);
        await cargar();
      } catch (err) { toast("No se pudo borrar", err.message, "error"); }
      return;
    }
    const b = e.target.closest("button[data-estado]");
    if (!b) return;
    const tr = b.closest("tr");
    b.classList.add("cargando");
    try {
      const a = await consulta(`/alertas/${tr.dataset.id}`, { metodo: "PATCH", cuerpo: { estado: b.dataset.estado } });
      const nueva = fila(a);
      nueva.className = "cambiado";
      tr.replaceWith(nueva);
    } catch (err) {
      toast("No se pudo cambiar", err.message, "error");
      b.classList.remove("cargando");
    }
  });

  const baja = on("alertas_nuevas", (d) => {
    if (d.tipo !== "alerta") return;
    if (pagina === 1 && !hayFiltros()) {
      cuerpo.querySelector(".vacio")?.closest("tr")?.remove();
      cuerpo.prepend(fila({ ...d, estado: "nueva" }, true));
      while (cuerpo.children.length > TAMANO) cuerpo.lastElementChild.remove();
      total++;
      raiz.querySelector("#info").textContent = `${fmtNum(total)} alertas · página 1`;
    } else {
      enVivo++;
      aviso.innerHTML = `<div class="aviso"><span><b class="rojo">${enVivo}</b> alerta(s) nueva(s) en vivo</span>
        <button class="btn mini" id="recargar">Actualizar</button></div>`;
      aviso.querySelector("#recargar").onclick = cargar;
    }
  });

  await cargar();
  return baja;
}
