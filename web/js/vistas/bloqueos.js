/* Lista de bloqueo: CRUD completo sobre seg.lista_bloqueo.
   - Crear:      bloqueo manual (POST /bloqueos)
   - Leer:       la lista, con filtros (GET /bloqueos)
   - Actualizar: desbloquear / volver a bloquear (PATCH /bloqueos/{ip})
   - Eliminar:   quitar la IP de la lista (DELETE /bloqueos/{ip})
   Las IPs que el trigger bloqueó por reincidencia aparecen como "automático".
   Cada cambio queda registrado en la auditoría. */
import { consulta, on } from "../api.js";
import { esc, fmtFecha, fmtNum, toast, conCarga } from "../util.js";

export async function montar(raiz) {
  raiz.innerHTML = `
    <p class="texto-ayuda">Cuando una IP acumula <b>3 o más alertas graves</b> no descartadas (parámetro <code>bloqueo_min_alertas</code>),
      el trigger <code>trg_alertas_respuesta</code> la añade aquí sin intervención humana. También se puede bloquear una IP
      a mano (si luego acumula alertas, conserva su motivo), desbloquearla o eliminarla de la lista. Cada cambio queda auditado con el usuario que lo hizo (<code>svc_consulta</code>).</p>
    <article class="tarjeta" style="--i:0;margin-bottom:18px">
      <header class="cab"><h3 class="etiqueta roja">Bloquear una IP a mano</h3><span class="sub">POST /bloqueos · origen = manual</span></header>
      <form class="filtros" id="nuevo" style="margin-bottom:0">
        <label class="campo"><span>IP</span><input type="text" name="ip" placeholder="198.51.100.66" required autocomplete="off" spellcheck="false"></label>
        <label class="campo" style="flex:1;min-width:240px"><span>Motivo</span>
          <input type="text" name="motivo" placeholder="IP en lista negra externa" required minlength="3" maxlength="300"></label>
        <button class="btn peligro" type="submit">Bloquear</button>
      </form>
    </article>
    <div class="pestanas" id="pestanas">
      <button data-f="" class="activa">Todas</button><button data-f="true">Activas</button><button data-f="false">Desbloqueadas</button>
    </div>
    <section class="bloqueos" id="lista"></section>`;

  const lista = raiz.querySelector("#lista");
  let filtro = "";

  async function cargar() {
    const filas = await consulta("/bloqueos", { params: { activa: filtro } });
    if (!filas.length) { lista.innerHTML = `<div class="vacio">No hay IPs en esta lista</div>`; return; }
    lista.innerHTML = filas.map((b, i) => `
      <article class="tarjeta bloqueo ${b.activa ? "alerta-borde" : "inactiva"}" style="--i:${i}" data-ip="${esc(b.ip)}">
        <div class="ip"><span class="icono-bloqueo"></span>${esc(b.ip)}</div>
        <dl class="datos">
          <dt>Estado</dt><dd>${b.activa ? '<span class="rojo">bloqueada</span>' : '<span class="atenuado">desbloqueada</span>'}</dd>
          <dt>Origen</dt><dd><span class="chip ${b.origen === "manual" ? "usuario" : "sev-3"}">${esc(b.origen)}</span></dd>
          <dt>Motivo</dt><dd>${esc(b.motivo)}</dd>
          <dt>Alertas</dt><dd class="mono">${fmtNum(b.alertas)}${b.alerta_id ? ` <span class="atenuado">· última #${esc(b.alerta_id)}</span>` : ""}</dd>
          <dt>Desde</dt><dd class="mono">${esc(fmtFecha(b.desde))} UTC</dd>
        </dl>
        <div class="botones">
          ${b.activa ? `<button class="btn ok" data-activa="false">Desbloquear</button>`
                     : `<button class="btn peligro" data-activa="true">Volver a bloquear</button>`}
          <a class="btn" href="#/ip/${encodeURIComponent(b.ip)}">Investigar</a>
          <button class="btn mini" data-eliminar title="Quitar de la lista (DELETE)">Eliminar</button>
        </div>
      </article>`).join("");
  }

  raiz.querySelector("#pestanas").addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    raiz.querySelectorAll("#pestanas button").forEach((x) => x.classList.toggle("activa", x === b));
    filtro = b.dataset.f;
    cargar();
  });

  const form = raiz.querySelector("#nuevo");
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const datos = Object.fromEntries(new FormData(form));
    try {
      await conCarga(form.querySelector("button"), consulta("/bloqueos", { metodo: "POST", cuerpo: datos }));
      toast("IP bloqueada a mano", `${datos.ip} · registrado en auditoría`, "ok");
      form.reset();
      await cargar();
    } catch (err) { toast("No se pudo bloquear", err.message, "error"); }
  });

  lista.addEventListener("click", async (e) => {
    const ip = e.target.closest("[data-ip]")?.dataset.ip;
    const cambiar = e.target.closest("button[data-activa]");
    const eliminar = e.target.closest("button[data-eliminar]");
    try {
      if (cambiar) {
        const activa = cambiar.dataset.activa === "true";
        await conCarga(cambiar, consulta(`/bloqueos/${encodeURIComponent(ip)}`, { metodo: "PATCH", cuerpo: { activa } }));
        toast(activa ? "IP bloqueada de nuevo" : "IP desbloqueada", `${ip} · registrado en auditoría`, "ok");
      } else if (eliminar) {
        if (!confirm(`¿Quitar ${ip} de la lista de bloqueo? Queda registrado en la auditoría.`)) return;
        await conCarga(eliminar, consulta(`/bloqueos/${encodeURIComponent(ip)}`, { metodo: "DELETE" }));
        toast("IP eliminada de la lista", `${ip} · registrado en auditoría`, "ok");
      } else return;
      await cargar();
    } catch (err) { toast("No se pudo cambiar", err.message, "error"); }
  });

  const baja = on("bloqueos", () => cargar().catch(() => {}));
  await cargar();
  return baja;
}
