/* Reglas de detección: ajustar umbral, activar/desactivar y reevaluar un día. */
import { consulta } from "../api.js";
import { barrasHorizontales } from "../graficos.js";
import { chipSev, contar, esc, toast, conCarga, COLOR_REGLA, NOMBRE_REGLA } from "../util.js";

const UNIDAD = { PORTSCAN: "puertos distintos / min", FUERZA_BRUTA: "flujos a 21/22 / min", FLOOD: "flujos al mismo destino / min" };

export async function montar(raiz) {
  const [reglas, cargas] = await Promise.all([consulta("/reglas"), consulta("/cargas")]);
  const ultimoDia = cargas.map((c) => c.dia).sort().at(-1) ?? "2017-07-05";

  raiz.innerHTML = `
    <p class="texto-ayuda">Las reglas viven en la tabla <code>ref.reglas</code>. El trigger de detección las lee en cada inserción,
      así que un cambio aplica de inmediato a los flujos en vivo. Para los datos ya cargados, usa <b>Reevaluar</b>.</p>
    <section class="rejilla rejilla-3" id="reglas">
      ${reglas.map((r, i) => `
        <article class="tarjeta regla ${r.activa ? "" : "inactiva"}" style="--i:${i}" data-codigo="${esc(r.codigo)}">
          <div class="cab" style="margin-bottom:0">
            <span class="codigo" style="color:${COLOR_REGLA[r.codigo] ?? "inherit"}">${esc(r.codigo)}</span>
            <span class="acciones">${chipSev(r.severidad)}</span>
          </div>
          <p class="desc">${esc(r.descripcion)}</p>
          <div class="umbral">
            <input type="number" min="1" value="${r.umbral}" data-campo="umbral" aria-label="Umbral">
            <span class="atenuado" style="font-size:12.5px">${esc(UNIDAD[r.codigo] ?? "")}</span>
          </div>
          <input type="range" min="1" max="${Math.max(r.umbral * 4, 400)}" value="${r.umbral}" data-campo="rango" aria-label="Umbral (deslizador)">
          <div class="pie" style="margin-top:14px">
            <label class="interruptor"><input type="checkbox" data-campo="activa" ${r.activa ? "checked" : ""}><span class="riel"></span>activa</label>
            <button class="btn" data-guardar disabled>Guardar</button>
          </div>
        </article>`).join("")}
    </section>
    <div class="separador"></div>
    <article class="tarjeta" style="--i:4">
      <header class="cab"><h3 class="etiqueta">Reevaluar un día</h3><span class="sub">CALL seg.sp_reevaluar_reglas(fecha)</span></header>
      <p class="texto-ayuda">Recalcula las alertas de ese día con los umbrales actuales, sin recargar los datos: quita las que
        ya no superan el umbral y añade las nuevas. Las que siguen siendo válidas conservan su estado (revisada o descartada).
        Útil para ver cómo cambia la detección al afinar una regla.</p>
      <div class="filtros">
        <label class="campo"><span>Día</span><input type="date" id="dia" value="${esc(ultimoDia)}"></label>
        <button class="btn peligro" id="reevaluar">Reevaluar</button>
      </div>
      <div id="resultado"></div>
    </article>`;

  // sincroniza número y deslizador; habilita "Guardar" si algo cambió
  raiz.querySelector("#reglas").addEventListener("input", (e) => {
    const tarjeta = e.target.closest(".regla");
    const num = tarjeta.querySelector('[data-campo="umbral"]');
    const rango = tarjeta.querySelector('[data-campo="rango"]');
    if (e.target === rango) num.value = rango.value;
    if (e.target === num) rango.value = num.value;
    const original = reglas.find((r) => r.codigo === tarjeta.dataset.codigo);
    const activa = tarjeta.querySelector('[data-campo="activa"]').checked;
    tarjeta.querySelector("[data-guardar]").disabled = Number(num.value) === original.umbral && activa === original.activa;
  });

  raiz.querySelector("#reglas").addEventListener("click", async (e) => {
    const b = e.target.closest("[data-guardar]");
    if (!b) return;
    const tarjeta = b.closest(".regla");
    const codigo = tarjeta.dataset.codigo;
    const cuerpo = { umbral: Number(tarjeta.querySelector('[data-campo="umbral"]').value),
                     activa: tarjeta.querySelector('[data-campo="activa"]').checked };
    try {
      const r = await conCarga(b, consulta(`/reglas/${codigo}`, { metodo: "PATCH", cuerpo }));
      Object.assign(reglas.find((x) => x.codigo === codigo), r);
      tarjeta.classList.toggle("inactiva", !r.activa);
      b.disabled = true;
      toast(`Regla ${codigo} actualizada`, `umbral ${r.umbral} · ${r.activa ? "activa" : "inactiva"} · auditado`, "ok");
    } catch (err) { toast("No se pudo guardar", err.message, "error"); }
  });

  raiz.querySelector("#reevaluar").addEventListener("click", async (e) => {
    const dia = raiz.querySelector("#dia").value;
    if (!dia) return;
    const res = raiz.querySelector("#resultado");
    try {
      const r = await conCarga(e.currentTarget, consulta("/reglas/reevaluar", { metodo: "POST", params: { fecha: dia } }));
      res.innerHTML = `
        <div class="resultado-reev">
          <div class="cifra"><b id="r-antes">0</b><small>alertas antes</small></div>
          <div class="cifra"><b id="r-desp" class="rojo">0</b><small>alertas después</small></div>
          <div id="r-barras"></div>
        </div>`;
      contar(res.querySelector("#r-antes"), r.alertas_antes);
      contar(res.querySelector("#r-desp"), r.alertas_despues);
      barrasHorizontales(res.querySelector("#r-barras"),
        r.por_regla.map((x) => ({ nombre: NOMBRE_REGLA[x.regla] ?? x.regla, valor: x.alertas, color: COLOR_REGLA[x.regla] })));
      toast("Reevaluación terminada", `${dia}: ${r.alertas_antes} → ${r.alertas_despues} alertas`, "ok");
    } catch (err) { toast("No se pudo reevaluar", err.message, "error"); }
  });
}
