/* Auditoría: cambios registrados por el trigger seg.tg_auditar en reglas, parámetros, lista de bloqueo,
   catálogo de tipos de ataque y alertas borradas desde la web. */
import { consulta } from "../api.js";
import { esc, fmtFecha, fmtNum, toast } from "../util.js";

const TAMANO = 30;

/** Muestra solo lo que cambió: "umbral: 80 → 50". */
function diferencias(a) {
  const antes = a.antes ?? {}, despues = a.despues ?? {};
  if (a.operacion === "INSERT") return Object.entries(despues).map(([k, v]) => `<span class="clave">${esc(k)}:</span> <span class="despues">${esc(JSON.stringify(v))}</span>`).join(" · ");
  if (a.operacion === "DELETE") return Object.entries(antes).map(([k, v]) => `<span class="clave">${esc(k)}:</span> <span class="antes">${esc(JSON.stringify(v))}</span>`).join(" · ");
  const claves = Object.keys({ ...antes, ...despues }).filter((k) => JSON.stringify(antes[k]) !== JSON.stringify(despues[k]));
  if (!claves.length) return '<span class="atenuado">sin cambios visibles</span>';
  return claves.map((k) => `<span class="clave">${esc(k)}:</span> <span class="antes">${esc(JSON.stringify(antes[k]))}</span> → <span class="despues">${esc(JSON.stringify(despues[k]))}</span>`).join(" · ");
}

/** Identificador legible del registro afectado. */
const registro = (a) => {
  const r = a.despues ?? a.antes ?? {};
  return r.codigo ?? r.ip ?? r.clave ?? r.etiqueta ?? (a.tabla === "seg.alertas" ? `alerta #${r.id}` : "—");
};

export async function montar(raiz) {
  raiz.innerHTML = `
    <article class="tarjeta">
      <p class="texto-ayuda">Cada INSERT, UPDATE o DELETE en <code>ref.reglas</code>, <code>ref.parametros</code>,
        <code>ref.tipo_ataque</code> y <code>seg.lista_bloqueo</code>, y cada alerta borrada desde la web, queda aquí con el estado anterior y el nuevo. La columna <b>usuario</b> es el
        <code>session_user</code>: el rol con el que se conectó quien hizo el cambio (p. ej. <code>svc_consulta</code> desde esta web).
        Los microservicios no pueden escribir ni borrar esta tabla.</p>
      <div class="filtros">
        <label class="campo"><span>Tabla</span>
          <select id="tabla"><option value="">todas</option><option>ref.reglas</option><option>ref.parametros</option><option>seg.lista_bloqueo</option><option>ref.tipo_ataque</option><option>seg.alertas</option></select></label>
      </div>
      <div class="tabla-cont"><table class="tabla">
        <thead><tr><th>Fecha (UTC)</th><th>Usuario</th><th>Tabla</th><th>Operación</th><th>Registro</th><th>Cambios</th></tr></thead>
        <tbody id="cuerpo"></tbody>
      </table></div>
      <div class="paginacion"><span id="info"></span>
        <span><button class="btn mini" id="ant">← Anterior</button> <button class="btn mini" id="sig">Siguiente →</button></span></div>
    </article>`;

  let pagina = 1;
  async function cargar() {
    try {
      const r = await consulta("/auditoria", { params: { tabla: raiz.querySelector("#tabla").value, pagina, tamano: TAMANO } });
      raiz.querySelector("#cuerpo").innerHTML = r.datos.map((a) => `
        <tr><td class="mono">${esc(fmtFecha(a.fecha, true))}</td>
          <td><span class="chip usuario">${esc(a.usuario)}</span></td>
          <td class="mono">${esc(a.tabla)}</td>
          <td><span class="chip ${a.operacion === "DELETE" ? "sev-3" : a.operacion === "INSERT" ? "revisada" : ""}">${esc(a.operacion)}</span></td>
          <td class="mono">${esc(registro(a))}</td>
          <td class="cambio">${diferencias(a)}</td></tr>`).join("")
        || '<tr><td colspan="6" class="vacio">Sin registros</td></tr>';
      const paginas = Math.max(1, Math.ceil(r.total / TAMANO));
      raiz.querySelector("#info").textContent = `${fmtNum(r.total)} registros · página ${pagina} de ${paginas}`;
      raiz.querySelector("#ant").disabled = pagina <= 1;
      raiz.querySelector("#sig").disabled = pagina >= paginas;
    } catch (e) { toast("Error al cargar la auditoría", e.message, "error"); }
  }
  raiz.querySelector("#tabla").addEventListener("change", () => { pagina = 1; cargar(); });
  raiz.querySelector("#ant").onclick = () => { pagina--; cargar(); };
  raiz.querySelector("#sig").onclick = () => { pagina++; cargar(); };
  await cargar();
}
