/* Flujos de red: CRUD sobre core.flujos a través de svc-ingesta.
   - Crear:  un flujo a mano (POST /flujos). Pasa por los mismos triggers que el tráfico en vivo:
             validación, detección de reglas y, si toca, alerta y bloqueo.
   - Leer:   lista filtrable y paginada (GET /flujos).
   - Borrar: solo los que no vienen de una carga batch (DELETE /flujos/{id}).
   Un flujo es un hecho registrado (como una transacción bancaria): no se edita. */
import { consulta, ingesta } from "../api.js";
import { conCarga, enlaceIp, esc, fmtBytes, fmtFecha, fmtNum, toast } from "../util.js";

const TAMANO = 25;
const PROTOCOLOS = { 6: "TCP", 17: "UDP", 1: "ICMP" };

function fila(f) {
  const origen = f.carga_id
    ? `<span class="chip" title="Viene de la carga batch #${f.carga_id}">carga #${esc(f.carga_id)}</span>`
    : `<span class="chip usuario" title="Entró en vivo o a mano (carga_id vacío)">en vivo</span>`;
  const accion = f.carga_id
    ? `<span class="atenuado" style="font-size:12px" title="Para cambiar datos de una carga se recarga el día">—</span>`
    : `<button class="btn mini peligro" data-eliminar>Eliminar</button>`;
  return `<tr data-id="${f.id}">
    <td class="mono atenuado">#${f.id}</td>
    <td class="mono">${esc(fmtFecha(f.ts, true))}</td>
    <td>${enlaceIp(f.src_ip)}<span class="mono atenuado">:${f.src_port ?? "—"}</span></td>
    <td class="mono">${esc(f.dst_ip)}:${f.dst_port ?? "—"}</td>
    <td class="mono">${esc(PROTOCOLOS[f.protocol] ?? f.protocol ?? "—")}</td>
    <td><span class="chip ${f.etiqueta === "BENIGN" ? "" : f.etiqueta === "DESCONOCIDA" ? "descartada" : "sev-3"}">${esc(f.etiqueta)}</span></td>
    <td class="num">${fmtNum((f.fwd_pkts ?? 0) + (f.bwd_pkts ?? 0))}</td>
    <td class="num">${fmtBytes((f.fwd_bytes ?? 0) + (f.bwd_bytes ?? 0))}</td>
    <td>${origen}</td>
    <td style="white-space:nowrap">${accion}</td></tr>`;
}

export async function montar(raiz) {
  const tipos = await consulta("/tipos-ataque");
  const opcionesEtiqueta = tipos.map((t) => `<option value="${esc(t.etiqueta)}">${esc(t.etiqueta)}</option>`).join("");

  raiz.innerHTML = `
    <p class="texto-ayuda">Un <b>flujo</b> es el resumen de una conversación entre dos equipos. Aquí se ven los guardados en
      <code>core.flujos</code> y se pueden crear o borrar a mano. Un flujo creado aquí pasa por los mismos <b>triggers</b> que el
      tráfico en vivo: se valida, se evalúan las reglas y, si supera un umbral, nace una alerta. Los flujos de una carga batch no
      se borran uno a uno (se recarga el día), y ningún flujo se edita: es un hecho registrado.</p>

    <article class="tarjeta" style="--i:0;margin-bottom:18px">
      <header class="cab"><h3 class="etiqueta">Crear un flujo a mano</h3><span class="sub">POST /api/ingesta/flujos</span></header>
      <form class="filtros" id="nuevo" style="margin-bottom:0">
        <label class="campo"><span>IP origen</span><input type="text" name="src_ip" required placeholder="10.0.0.5" size="14" spellcheck="false"></label>
        <label class="campo"><span>Puerto origen</span><input type="number" name="src_port" min="0" max="65535" placeholder="51000" style="width:110px"></label>
        <label class="campo"><span>IP destino</span><input type="text" name="dst_ip" required placeholder="192.168.10.50" size="14" spellcheck="false"></label>
        <label class="campo"><span>Puerto destino</span><input type="number" name="dst_port" min="0" max="65535" placeholder="22" style="width:110px"></label>
        <label class="campo"><span>Protocolo</span><select name="protocol"><option value="6">TCP</option><option value="17">UDP</option><option value="1">ICMP</option></select></label>
        <label class="campo"><span>Etiqueta</span><select name="etiqueta">${opcionesEtiqueta}</select></label>
        <label class="campo"><span>Fecha y hora (UTC)</span><input type="datetime-local" name="ts" title="Vacío = ahora"></label>
        <label class="campo"><span>Duración (µs)</span><input type="number" name="duration_us" min="0" placeholder="1500" style="width:110px"></label>
        <button class="btn peligro" type="submit">Crear flujo</button>
      </form>
      <p class="texto-ayuda" style="margin:10px 0 0">Fecha vacía = ahora. Solo se aceptan fechas desde 2017 hasta mañana
        (lo valida la función <code>core.fn_crear_particion</code>).</p>
    </article>

    <article class="tarjeta" style="--i:1">
      <header class="cab"><h3 class="etiqueta">Flujos guardados</h3><span class="sub">GET /api/ingesta/flujos · los más recientes primero</span></header>
      <form class="filtros" id="filtros">
        <label class="campo"><span>IP origen</span><input type="text" name="src_ip" size="14" spellcheck="false"></label>
        <label class="campo"><span>IP destino</span><input type="text" name="dst_ip" size="14" spellcheck="false"></label>
        <label class="campo"><span>Etiqueta</span><select name="etiqueta"><option value="">todas</option>${opcionesEtiqueta}</select></label>
        <label class="campo"><span>Día</span><input type="date" name="dia"></label>
        <label class="campo"><span>Origen</span><select name="origen"><option value="">todos</option>
          <option value="manual">en vivo / a mano</option><option value="carga">carga batch</option></select></label>
        <button class="btn" type="submit">Filtrar</button>
        <button class="btn" type="reset">Limpiar</button>
      </form>
      <div class="tabla-cont"><table class="tabla">
        <thead><tr><th>ID</th><th>Fecha (UTC)</th><th>Origen</th><th>Destino</th><th>Proto</th><th>Etiqueta</th>
          <th class="num">Paquetes</th><th class="num">Bytes</th><th>Entrada</th><th></th></tr></thead>
        <tbody id="cuerpo"></tbody>
      </table></div>
      <div class="paginacion"><span id="info"></span>
        <span><button class="btn mini" id="ant">← Anterior</button> <button class="btn mini" id="sig">Siguiente →</button></span></div>
    </article>`;

  const nuevo = raiz.querySelector("#nuevo");
  const filtros = raiz.querySelector("#filtros");
  const cuerpo = raiz.querySelector("#cuerpo");
  nuevo.etiqueta.value = "DESCONOCIDA";
  let pagina = 1;

  async function cargar() {
    try {
      const r = await ingesta("/flujos", { params: { ...Object.fromEntries(new FormData(filtros)), pagina, tamano: TAMANO } });
      cuerpo.innerHTML = r.datos.map(fila).join("") || `<tr><td colspan="10" class="vacio">No hay flujos con esos filtros</td></tr>`;
      const paginas = Math.max(1, Math.ceil(r.total / TAMANO));
      raiz.querySelector("#info").textContent = `${fmtNum(r.total)} flujos · página ${fmtNum(pagina)} de ${fmtNum(paginas)}`;
      raiz.querySelector("#ant").disabled = pagina <= 1;
      raiz.querySelector("#sig").disabled = pagina >= paginas;
    } catch (e) { toast("Error al cargar los flujos", e.message, "error"); }
  }

  nuevo.addEventListener("submit", async (e) => {
    e.preventDefault();
    const d = Object.fromEntries(new FormData(nuevo));
    // Solo se envía lo que tiene valor; los números como números y la hora como UTC ("Z")
    const cuerpoFlujo = { src_ip: d.src_ip.trim(), dst_ip: d.dst_ip.trim(), protocol: Number(d.protocol), etiqueta: d.etiqueta };
    for (const k of ["src_port", "dst_port", "duration_us"]) if (d[k] !== "") cuerpoFlujo[k] = Number(d[k]);
    if (d.ts) cuerpoFlujo.ts = `${d.ts.length === 16 ? `${d.ts}:00` : d.ts}Z`;
    try {
      const r = await conCarga(nuevo.querySelector("button[type=submit]"), ingesta("/flujos", { metodo: "POST", cuerpo: cuerpoFlujo }));
      toast("Flujo creado", r.alertas_nuevas.length
        ? `${r.alertas_nuevas.length} alerta(s) nueva(s): ${r.alertas_nuevas.map((a) => a.regla).join(", ")}`
        : `Sin alertas · ${r.milisegundos} ms`, r.alertas_nuevas.length ? "alerta" : "ok");
      filtros.reset();          // el evento "reset" vuelve a la página 1 y recarga la lista
    } catch (err) { toast("No se pudo crear el flujo", err.message, "error"); }
  });

  cuerpo.addEventListener("click", async (e) => {
    const b = e.target.closest("button[data-eliminar]");
    if (!b) return;
    const id = b.closest("tr").dataset.id;
    if (!confirm(`¿Borrar el flujo #${id}? Las alertas que ya generó se conservan.`)) return;
    try {
      await conCarga(b, ingesta(`/flujos/${id}`, { metodo: "DELETE" }));
      toast("Flujo borrado", `#${id}`, "ok");
      await cargar();
    } catch (err) { toast("No se pudo borrar", err.message, "error"); }
  });

  filtros.addEventListener("submit", (e) => { e.preventDefault(); pagina = 1; cargar(); });
  filtros.addEventListener("reset", () => setTimeout(() => { pagina = 1; cargar(); }));
  raiz.querySelector("#ant").onclick = () => { pagina--; cargar(); };
  raiz.querySelector("#sig").onclick = () => { pagina++; cargar(); };
  await cargar();
}
