/* Catálogos: CRUD del catálogo de tipos de ataque (ref.tipo_ataque) y de los parámetros
   (ref.parametros), a través de svc-consulta. Las reglas de integridad viven en la base:
   - la clave foránea de core.flujos impide borrar una etiqueta que usan flujos;
   - el trigger trg_proteger_* impide tocar los datos del sistema (BENIGN, DESCONOCIDA,
     y borrar bloqueo_min_alertas);
   - un CHECK obliga a que bloqueo_min_alertas sea un entero positivo.
   La web solo muestra lo que responde la API; todo cambio queda en la auditoría. */
import { consulta } from "../api.js";
import { conCarga, esc, fmtNum, toast } from "../util.js";

function filaTipo(t) {
  const bloqueado = t.sistema ? "disabled" : "";
  return `<tr data-etiqueta="${esc(t.etiqueta)}">
    <td class="mono">${esc(t.etiqueta)}${t.sistema ? ' <span class="chip descartada" title="Protegida por el trigger trg_proteger_tipo_ataque">sistema</span>' : ""}</td>
    <td><input type="text" data-campo="categoria" value="${esc(t.categoria)}" maxlength="60" style="width:150px" ${bloqueado}></td>
    <td><label class="interruptor"><input type="checkbox" data-campo="es_ataque" ${t.es_ataque ? "checked" : ""} ${bloqueado}><span class="riel"></span>${t.es_ataque ? "ataque" : "normal"}</label></td>
    <td class="num">${fmtNum(t.flujos)}</td>
    <td style="white-space:nowrap">
      <button class="btn mini ok" data-guardar disabled>Guardar</button>
      <button class="btn mini peligro" data-eliminar ${bloqueado}
        title="${t.flujos ? `En uso por ${fmtNum(t.flujos)} flujos: la clave foránea lo impedirá` : "Borrar la etiqueta"}">Eliminar</button></td></tr>`;
}

function filaParametro(p) {
  return `<tr data-clave="${esc(p.clave)}">
    <td class="mono">${esc(p.clave)}${p.sistema ? ' <span class="chip descartada" title="No se puede borrar: lo lee el trigger de respuesta">sistema</span>' : ""}</td>
    <td><input type="text" data-campo="valor" value="${esc(p.valor)}" maxlength="200" style="width:160px"></td>
    <td style="white-space:nowrap">
      <button class="btn mini ok" data-guardar disabled>Guardar</button>
      <button class="btn mini peligro" data-eliminar ${p.sistema ? "disabled" : ""}>Eliminar</button></td></tr>`;
}

export async function montar(raiz) {
  raiz.innerHTML = `
    <p class="texto-ayuda">Las tablas de configuración del IDS, con CRUD completo (crear, ver, cambiar y borrar). Cada cambio
      lo registra la <b>auditoría</b> con el usuario <code>svc_consulta</code>. Las protecciones no están en la web sino en
      <b>PostgreSQL</b>: si intentas algo que rompería los datos, la base lo rechaza y aquí ves su explicación.</p>

    <article class="tarjeta" style="--i:0;margin-bottom:18px">
      <header class="cab"><h3 class="etiqueta roja">Tipos de ataque</h3><span class="sub">ref.tipo_ataque · /api/consulta/tipos-ataque</span></header>
      <p class="texto-ayuda">Las etiquetas que puede tener un flujo. <b>Flujos</b> = cuántos la usan: una etiqueta en uso no se
        puede borrar (clave foránea de <code>core.flujos</code>). La etiqueta en sí no se cambia, porque es la clave primaria.
        <i>¿Es ataque?</i> decide cómo cuenta en la precisión y el F1 de las reglas.</p>
      <form class="filtros" id="nuevo-tipo">
        <label class="campo"><span>Etiqueta</span><input type="text" name="etiqueta" required maxlength="60" placeholder="DNS Tunneling" size="18"></label>
        <label class="campo"><span>Categoría</span><input type="text" name="categoria" required maxlength="60" placeholder="Exfiltración" size="16"></label>
        <label class="interruptor" style="align-self:center"><input type="checkbox" name="es_ataque" checked><span class="riel"></span>es ataque</label>
        <button class="btn peligro" type="submit">Añadir</button>
      </form>
      <div class="tabla-cont"><table class="tabla">
        <thead><tr><th>Etiqueta</th><th>Categoría</th><th>¿Es ataque?</th><th class="num">Flujos</th><th></th></tr></thead>
        <tbody id="tipos"></tbody></table></div>
    </article>

    <article class="tarjeta" style="--i:1">
      <header class="cab"><h3 class="etiqueta">Parámetros</h3><span class="sub">ref.parametros · /api/consulta/parametros</span></header>
      <p class="texto-ayuda"><code>bloqueo_min_alertas</code> = cuántas alertas graves bloquean una IP. Se puede cambiar (solo
        un entero positivo, lo exige un CHECK) pero no borrar. Aplica a las alertas nuevas; los bloqueos ya hechos no cambian.</p>
      <form class="filtros" id="nuevo-parametro">
        <label class="campo"><span>Clave</span><input type="text" name="clave" required pattern="[a-z][a-z0-9_]{0,59}" maxlength="60"
          placeholder="retencion_dias" size="18" title="minúsculas, números y _; empieza por letra"></label>
        <label class="campo"><span>Valor</span><input type="text" name="valor" required maxlength="200" placeholder="30" size="14"></label>
        <button class="btn" type="submit">Añadir</button>
      </form>
      <div class="tabla-cont"><table class="tabla">
        <thead><tr><th>Clave</th><th>Valor</th><th></th></tr></thead>
        <tbody id="parametros"></tbody></table></div>
    </article>`;

  const tbTipos = raiz.querySelector("#tipos");
  const tbParam = raiz.querySelector("#parametros");
  let tipos = [], parametros = [];

  async function cargarTipos() {
    tipos = await consulta("/tipos-ataque");
    tbTipos.innerHTML = tipos.map(filaTipo).join("");
  }
  async function cargarParametros() {
    parametros = await consulta("/parametros");
    tbParam.innerHTML = parametros.map(filaParametro).join("") || `<tr><td colspan="3" class="vacio">Sin parámetros</td></tr>`;
  }

  // Habilita "Guardar" solo si algo cambió respecto a lo que hay en la base
  tbTipos.addEventListener("input", (e) => {
    const tr = e.target.closest("tr");
    const t = tipos.find((x) => x.etiqueta === tr.dataset.etiqueta);
    const cat = tr.querySelector('[data-campo="categoria"]').value.trim();
    const ata = tr.querySelector('[data-campo="es_ataque"]').checked;
    tr.querySelector("[data-guardar]").disabled = !cat || (cat === t.categoria && ata === t.es_ataque);
  });
  tbParam.addEventListener("input", (e) => {
    const tr = e.target.closest("tr");
    const p = parametros.find((x) => x.clave === tr.dataset.clave);
    const v = tr.querySelector('[data-campo="valor"]').value.trim();
    tr.querySelector("[data-guardar]").disabled = !v || v === p.valor;
  });

  tbTipos.addEventListener("click", async (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    const tr = b.closest("tr");
    const etiqueta = tr.dataset.etiqueta;
    const ruta = `/tipos-ataque/${encodeURIComponent(etiqueta)}`;
    try {
      if (b.matches("[data-guardar]")) {
        await conCarga(b, consulta(ruta, { metodo: "PATCH", cuerpo: {
          categoria: tr.querySelector('[data-campo="categoria"]').value.trim(),
          es_ataque: tr.querySelector('[data-campo="es_ataque"]').checked } }));
        toast("Tipo de ataque actualizado", `${etiqueta} · registrado en auditoría`, "ok");
      } else if (b.matches("[data-eliminar]")) {
        if (!confirm(`¿Borrar la etiqueta "${etiqueta}"? Si algún flujo la usa, la base lo impedirá.`)) return;
        await conCarga(b, consulta(ruta, { metodo: "DELETE" }));
        toast("Tipo de ataque borrado", `${etiqueta} · registrado en auditoría`, "ok");
      } else return;
      await cargarTipos();
    } catch (err) { toast("La base no lo permitió", err.message, "error"); }
  });

  tbParam.addEventListener("click", async (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    const clave = b.closest("tr").dataset.clave;
    const ruta = `/parametros/${encodeURIComponent(clave)}`;
    try {
      if (b.matches("[data-guardar]")) {
        const valor = b.closest("tr").querySelector('[data-campo="valor"]').value.trim();
        await conCarga(b, consulta(ruta, { metodo: "PATCH", cuerpo: { valor } }));
        toast("Parámetro actualizado", `${clave} = ${valor} · registrado en auditoría`, "ok");
      } else if (b.matches("[data-eliminar]")) {
        if (!confirm(`¿Borrar el parámetro "${clave}"?`)) return;
        await conCarga(b, consulta(ruta, { metodo: "DELETE" }));
        toast("Parámetro borrado", `${clave} · registrado en auditoría`, "ok");
      } else return;
      await cargarParametros();
    } catch (err) { toast("La base no lo permitió", err.message, "error"); }
  });

  const formTipo = raiz.querySelector("#nuevo-tipo");
  formTipo.addEventListener("submit", async (e) => {
    e.preventDefault();
    const d = new FormData(formTipo);
    try {
      await conCarga(formTipo.querySelector("button"), consulta("/tipos-ataque", { metodo: "POST", cuerpo: {
        etiqueta: d.get("etiqueta").trim(), categoria: d.get("categoria").trim(), es_ataque: d.get("es_ataque") === "on" } }));
      toast("Tipo de ataque añadido", `${d.get("etiqueta")} · registrado en auditoría`, "ok");
      formTipo.reset();
      await cargarTipos();
    } catch (err) { toast("La base no lo permitió", err.message, "error"); }
  });

  const formParam = raiz.querySelector("#nuevo-parametro");
  formParam.addEventListener("submit", async (e) => {
    e.preventDefault();
    const d = new FormData(formParam);
    try {
      await conCarga(formParam.querySelector("button"), consulta("/parametros", { metodo: "POST", cuerpo: {
        clave: d.get("clave").trim(), valor: d.get("valor").trim() } }));
      toast("Parámetro añadido", `${d.get("clave")} · registrado en auditoría`, "ok");
      formParam.reset();
      await cargarParametros();
    } catch (err) { toast("La base no lo permitió", err.message, "error"); }
  });

  await Promise.all([cargarTipos(), cargarParametros()]);
}
