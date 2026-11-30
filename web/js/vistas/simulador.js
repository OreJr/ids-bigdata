/* Simulador en vivo: lanza un ataque contra svc-ingesta (flujo a flujo) y muestra
   cómo la alerta llega por WebSocket en el momento exacto en que se supera el umbral.
   La barra de progreso es una estimación visual (la API responde al terminar);
   las alertas y los bloqueos que aparecen son reales (vienen de PostgreSQL). */
import { consulta, ingesta, on } from "../api.js";
import { ajustarCanvas, bucle, reducirMovimiento, esc, fmtNum, toast, conCarga } from "../util.js";

const TIPOS = {
  portscan:     { regla: "PORTSCAN",     nombre: "Escaneo de puertos", desc: "Una IP prueba muchos puertos distintos del mismo equipo.", defecto: 60 },
  fuerza_bruta: { regla: "FUERZA_BRUTA", nombre: "Fuerza bruta SSH",   desc: "Muchos intentos de conexión al puerto 22 en un minuto.",   defecto: 35 },
  flood:        { regla: "FLOOD",        nombre: "Flood HTTP",         desc: "Avalancha de conexiones al mismo destino:puerto (80).",    defecto: 220 },
};
const DESTINO = "192.168.10.50";
const ipAleatoria = () => `203.0.113.${1 + Math.floor(Math.random() * 254)}`;

// ------------------------------------------------------------ escena animada
class Escena {
  constructor(canvas) {
    this.canvas = canvas;
    this.paquetes = [];
    this.impactos = [];
    this.ondas = [];
    this.hebras = Array.from({ length: 7 }, (_, i) => ({ fase: i * 0.9, amp: 18 + i * 9, signo: i % 2 ? 1 : -1 }));
    this.estado = { ip: "—", tipo: null, enviando: false, ritmo: 0, alerta: 0, bloqueada: false, detectada: false };
    this.t = 0;
    this.dimensionar();
    this.ro = new ResizeObserver(() => this.dimensionar());
    this.ro.observe(canvas);
    this.parar = reducirMovimiento ? () => {} : bucle((t, dt) => { this.t = t; this.actualizar(dt); this.dibujar(); }, 45);
  }
  dimensionar() {
    Object.assign(this, ajustarCanvas(this.canvas, 2));
    this.A = { x: this.W * 0.13, y: this.H / 2 };
    this.B = { x: this.W * 0.85, y: this.H / 2 };
    if (reducirMovimiento) this.dibujar();
  }
  iniciar(ip, tipo, ritmo) {
    Object.assign(this.estado, { ip, tipo, enviando: true, ritmo, alerta: 0, detectada: false, bloqueada: false });
    this.impactos = [];
  }
  terminar() { this.estado.enviando = false; }
  alerta() { this.estado.alerta = 1; this.estado.detectada = true; this.ondas.push({ vida: 1 }, { vida: 1.35 }); }
  bloqueo() { this.estado.bloqueada = true; this.estado.enviando = false; this.ondas.push({ vida: 1, enA: true }); }
  destruir() { this.parar(); this.ro.disconnect(); }

  punto(h, t) {                    // punto t∈[0,1] de la hebra h (curva cúbica ondulante)
    const { A, B } = this;
    const w = Math.sin(this.t / 1500 + h.fase) * h.amp * h.signo;
    const p1 = { x: A.x + (B.x - A.x) * 0.33, y: A.y + w * 1.6 }, p2 = { x: A.x + (B.x - A.x) * 0.66, y: B.y - w * 1.6 };
    const u = 1 - t;
    return {
      x: u ** 3 * A.x + 3 * u * u * t * p1.x + 3 * u * t * t * p2.x + t ** 3 * B.x,
      y: u ** 3 * A.y + 3 * u * u * t * p1.y + 3 * u * t * t * p2.y + t ** 3 * B.y,
    };
  }

  actualizar(dt) {
    const e = this.estado;
    const tasa = e.enviando ? Math.min(0.9, e.ritmo * dt) : 0.025;      // en reposo: tráfico ambiental
    if (Math.random() < tasa && this.paquetes.length < 140) {
      this.paquetes.push({ h: this.hebras[Math.floor(Math.random() * this.hebras.length)], t: 0,
                           v: 0.012 + Math.random() * 0.01, ataque: e.enviando });
    }
    for (const p of this.paquetes) {
      p.t += p.v * (dt / 22);
      if (p.t >= 1 && p.ataque) {
        // escaneo: impactos repartidos (muchos puertos distintos); resto: concentrados (mismo puerto)
        const dispersion = e.tipo === "portscan" ? 2.6 : 0.35;
        this.impactos.push({ ang: Math.PI + (Math.random() - 0.5) * dispersion, vida: 1 });
        if (this.impactos.length > 70) this.impactos.shift();
      }
    }
    this.paquetes = this.paquetes.filter((p) => p.t < 1);
    for (const i of this.impactos) i.vida -= dt / 2200;
    this.impactos = this.impactos.filter((i) => i.vida > 0);
    for (const o of this.ondas) o.vida -= dt / 1500;
    this.ondas = this.ondas.filter((o) => o.vida > 0);
    if (e.alerta > 0) e.alerta = Math.max(0.25, e.alerta - dt / 3000);
  }

  dibujar() {
    const { ctx, W, H, A, B, t } = this;
    const e = this.estado;
    ctx.clearRect(0, 0, W, H);

    // hebras onduladas entre atacante y víctima
    for (const [i, h] of this.hebras.entries()) {
      ctx.beginPath();
      for (let k = 0; k <= 40; k++) { const p = this.punto(h, k / 40); k ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y); }
      const rojo = e.enviando || e.detectada;
      ctx.setLineDash(i % 2 ? [1.3, 4.5] : []);
      ctx.lineDashOffset = -t / 40;
      ctx.lineWidth = i % 2 ? 1 : 0.8;
      ctx.strokeStyle = rojo ? `rgba(240,106,90,${i % 2 ? 0.55 : 0.22})` : `rgba(88,166,227,${i % 2 ? 0.4 : 0.16})`;
      ctx.stroke();
    }
    ctx.setLineDash([]);

    // paquetes
    for (const p of this.paquetes) {
      const { x, y } = this.punto(p.h, p.t);
      const c = p.ataque ? "240,106,90" : "143,208,245";
      ctx.fillStyle = `rgba(${c},0.2)`; ctx.beginPath(); ctx.arc(x, y, 5, 0, 6.283); ctx.fill();
      ctx.fillStyle = `rgba(${c},1)`; ctx.beginPath(); ctx.arc(x, y, 1.9, 0, 6.283); ctx.fill();
    }

    // impactos alrededor de la víctima (escaneo: repartidos = puertos distintos; resto: concentrados)
    for (const i of this.impactos) {
      const r = 34 + (1 - i.vida) * 10;
      const x = B.x + Math.cos(i.ang) * r, y = B.y + Math.sin(i.ang) * r;
      ctx.fillStyle = `rgba(243,155,139,${i.vida * 0.8})`;
      ctx.beginPath(); ctx.arc(x, y, 1.6, 0, 6.283); ctx.fill();
    }

    // víctima
    const alerta = e.alerta;
    const cB = alerta > 0 ? "214,58,44" : "143,208,245";
    ctx.setLineDash([3, 6]);
    ctx.lineWidth = 1.2;
    ctx.strokeStyle = `rgba(${cB},0.7)`;
    ctx.beginPath(); ctx.arc(B.x, B.y, 26, t / 3000, t / 3000 + 6.283); ctx.stroke();
    ctx.setLineDash([]);
    ctx.fillStyle = `rgba(${cB},0.18)`; ctx.beginPath(); ctx.arc(B.x, B.y, 16 + alerta * 6, 0, 6.283); ctx.fill();
    ctx.fillStyle = `rgba(${cB},1)`; ctx.beginPath(); ctx.arc(B.x, B.y, 8, 0, 6.283); ctx.fill();

    // atacante
    const cA = "240,106,90";
    ctx.fillStyle = `rgba(${cA},0.2)`; ctx.beginPath(); ctx.arc(A.x, A.y, 18, 0, 6.283); ctx.fill();
    ctx.fillStyle = `rgba(${cA},1)`; ctx.beginPath(); ctx.arc(A.x, A.y, 8, 0, 6.283); ctx.fill();
    if (e.bloqueada) {
      ctx.strokeStyle = "rgba(240,106,90,0.95)"; ctx.lineWidth = 1.5;
      ctx.beginPath(); ctx.arc(A.x, A.y, 14, 0, 6.283); ctx.stroke();
      ctx.strokeStyle = "rgba(240,106,90,0.45)";
      ctx.beginPath(); ctx.arc(A.x, A.y, 20, 0, 6.283); ctx.stroke();
    }

    // ondas de detección / bloqueo
    for (const o of this.ondas) {
      const v = Math.min(1, o.vida);
      const c = o.enA ? A : B;
      ctx.strokeStyle = `rgba(214,58,44,${v})`; ctx.lineWidth = 2;
      ctx.beginPath(); ctx.arc(c.x, c.y, 24 + (1 - v) * 90, 0, 6.283); ctx.stroke();
    }

    // textos
    ctx.textAlign = "center";
    ctx.font = '600 12px "JetBrains Mono", monospace';
    ctx.fillStyle = "#e3eaf2";
    ctx.fillText(e.ip, A.x, A.y + 40);
    ctx.fillText(DESTINO, B.x, B.y + 46);
    ctx.font = '10px "JetBrains Mono", monospace';
    ctx.fillStyle = e.bloqueada ? "#f06a5a" : "#8f9bad";
    ctx.fillText(e.bloqueada ? "BLOQUEADA" : "ATACANTE", A.x, A.y + 56);
    ctx.fillStyle = e.detectada ? "#f06a5a" : "#8f9bad";
    ctx.fillText(e.detectada ? "ALERTA DETECTADA" : "SERVIDOR PROTEGIDO", B.x, B.y + 62);
  }
}

// ------------------------------------------------------------ vista
export async function montar(raiz) {
  const reglas = Object.fromEntries((await consulta("/reglas")).map((r) => [r.codigo, r]));

  raiz.innerHTML = `
    <section class="rejilla rejilla-panel">
      <article class="tarjeta alerta-borde" style="--i:0">
        <header class="cab"><h3 class="etiqueta roja">Lanzar un ataque simulado</h3>
          <span class="sub">POST /api/ingesta/simular/{tipo} · un INSERT por flujo</span></header>
        <div class="tipos-ataque" id="tipos">
          ${Object.entries(TIPOS).map(([k, t], i) => `
            <button class="tipo ${i === 0 ? "activo" : ""}" data-tipo="${k}">
              <b>${t.nombre}</b><span>${t.desc}</span>
              <em>umbral ${fmtNum(reglas[t.regla]?.umbral)} · regla ${t.regla}${reglas[t.regla]?.activa === false ? " (INACTIVA)" : ""}</em>
            </button>`).join("")}
        </div>
        <div class="opciones-sim">
          <label class="campo"><span>IP atacante</span>
            <input type="text" id="ip" placeholder="aleatoria (203.0.113.x)" autocomplete="off"></label>
          <label class="campo"><span>Flujos a enviar</span><input type="number" id="cantidad" min="1" max="1000"></label>
          <label class="campo"><span>Velocidad · pausa <b id="pausa-txt">15</b> ms</span>
            <input type="range" id="pausa" min="0" max="60" value="15"></label>
        </div>
        <div class="filtros" style="justify-content:space-between;margin-bottom:0">
          <label class="interruptor"><input type="checkbox" id="misma"><span class="riel"></span>
            repetir la misma IP <span class="atenuado" id="contador-ip"></span></label>
          <span style="display:flex;gap:10px">
            <button class="btn" id="limpiar" title="Borra flujos y alertas de 203.0.113.0/24 y desactiva sus bloqueos">Limpiar simulaciones</button>
            <button class="btn peligro grande" id="lanzar">Lanzar ataque</button>
          </span>
        </div>
        <div class="escena-cont"><canvas id="escena"></canvas></div>
        <div class="progreso"><div class="relleno" id="relleno"></div><div class="marca-umbral" id="marca" hidden></div></div>
        <div class="progreso-ley"><span id="prog-txt">listo</span><span id="res-txt" class="atenuado"></span></div>
        <div id="banners"></div>
      </article>

      <article class="tarjeta" style="--i:1">
        <header class="cab"><h3 class="etiqueta">Eventos en vivo</h3><span class="sub">WebSocket /ws</span></header>
        <p class="texto-ayuda">Lo que PostgreSQL avisa con <code>NOTIFY</code>, reenviado por svc-notificador.
          Consejo: lanza <b>3 ataques con la misma IP</b> (cualquier tipo) para ver el bloqueo automático.</p>
        <ul class="feed" id="eventos"><li class="vacio">Aún no hay eventos</li></ul>
      </article>
    </section>`;

  const $ = (s) => raiz.querySelector(s);
  const escena = new Escena($("#escena"));
  let tipo = "portscan", ultimaIp = null, ataquesMismaIp = 0, animProg = null, activo = null;

  const ponerDefecto = () => { $("#cantidad").value = TIPOS[tipo].defecto; };
  ponerDefecto();
  $("#tipos").addEventListener("click", (e) => {
    const b = e.target.closest(".tipo");
    if (!b) return;
    tipo = b.dataset.tipo;
    raiz.querySelectorAll(".tipo").forEach((x) => x.classList.toggle("activo", x === b));
    ponerDefecto();
  });
  $("#pausa").addEventListener("input", (e) => { $("#pausa-txt").textContent = e.target.value; });
  $("#misma").addEventListener("change", () => actualizarContador());
  function actualizarContador() {
    $("#contador-ip").textContent = $("#misma").checked && ultimaIp ? `· ${ultimaIp}: ${ataquesMismaIp} ataque(s)` : "";
  }

  function banner(html, clase = "") {
    const d = document.createElement("div");
    d.className = `banner-deteccion ${clase}`;
    d.innerHTML = `<span class="icono-bloqueo"></span><span>${html}</span>`;
    $("#banners").prepend(d);
    while ($("#banners").children.length > 3) $("#banners").lastElementChild.remove();
  }

  $("#lanzar").addEventListener("click", async (e) => {
    const n = Math.max(1, Math.min(1000, Number($("#cantidad").value) || TIPOS[tipo].defecto));
    const pausa = Number($("#pausa").value);
    let ip = $("#ip").value.trim();
    if (!ip) ip = $("#misma").checked && ultimaIp ? ultimaIp : ipAleatoria();
    ataquesMismaIp = ip === ultimaIp ? ataquesMismaIp + 1 : 1;
    ultimaIp = ip;
    actualizarContador();

    const regla = reglas[TIPOS[tipo].regla];
    const umbral = regla?.umbral ?? 0;
    const marca = $("#marca");
    marca.hidden = !(umbral && umbral <= n);
    marca.style.left = `${(100 * umbral) / n}%`;
    marca.dataset.texto = `umbral ${umbral}`;
    if (umbral > n) toast("No llegará al umbral", `${n} flujos < umbral ${umbral}: no debería generar alerta`, "info");

    activo = { ip, inicio: performance.now(), tipo };
    $("#banners").innerHTML = "";
    $("#res-txt").textContent = "";
    escena.iniciar(ip, tipo, n / Math.max(400, n * (pausa + 4)));

    // progreso estimado: n flujos × (pausa + ~4 ms de inserción)
    const estimado = n * (pausa + 4);
    const t0 = performance.now();
    cancelAnimationFrame(animProg);
    const avanzar = () => {
      const p = Math.min(0.97, (performance.now() - t0) / estimado);
      $("#relleno").style.width = `${p * 100}%`;
      $("#prog-txt").textContent = `enviando ≈ ${fmtNum(p * n)} / ${fmtNum(n)} flujos desde ${ip}`;
      animProg = requestAnimationFrame(avanzar);
    };
    avanzar();

    try {
      const r = await conCarga(e.currentTarget, ingesta(`/simular/${tipo}`, { metodo: "POST", params: { src_ip: ip, cantidad: n, pausa_ms: pausa } }));
      cancelAnimationFrame(animProg);
      $("#relleno").style.width = "100%";
      $("#prog-txt").textContent = `${fmtNum(r.flujos_enviados)} flujos insertados en ${fmtNum(r.milisegundos)} ms`;
      $("#res-txt").textContent = r.alertas_nuevas.length
        ? `alertas: ${r.alertas_nuevas.map((a) => `${a.regla} (en el flujo ${a.flujos})`).join(", ")}`
        : "sin alertas nuevas (¿umbral no alcanzado o mismo minuto ya alertado?)";
    } catch (err) {
      cancelAnimationFrame(animProg);
      toast("Error en la simulación", err.message, "error");
      $("#prog-txt").textContent = "error";
    } finally {
      escena.terminar();
    }
  });

  $("#limpiar").addEventListener("click", async (e) => {
    try {
      const [r, bloqueos] = await conCarga(e.currentTarget, Promise.all([
        ingesta("/simulaciones", { metodo: "DELETE" }),
        consulta("/bloqueos", { params: { activa: true } }),
      ]));
      const simulados = bloqueos.filter((b) => b.ip.startsWith("203.0.113."));
      await Promise.all(simulados.map((b) => consulta(`/bloqueos/${b.ip}`, { metodo: "PATCH", cuerpo: { activa: false } })));
      toast("Simulaciones borradas", `${fmtNum(r.flujos_borrados)} flujos, ${fmtNum(r.alertas_borradas)} alertas, ${simulados.length} bloqueos desactivados`, "ok");
    } catch (err) { toast("No se pudo limpiar", err.message, "error"); }
  });

  // eventos en vivo
  const lista = $("#eventos");
  function evento(html, clase) {
    lista.querySelector(".vacio")?.remove();
    const li = document.createElement("li");
    li.className = `nuevo ${clase}`;
    li.innerHTML = `<span class="bola"></span><div>${html}</div><time>${new Date().toISOString().slice(11, 19)}</time>`;
    lista.prepend(li);
    while (lista.children.length > 25) lista.lastElementChild.remove();
  }

  const bajaA = on("alertas_nuevas", (d) => {
    if (d.tipo !== "alerta") return;
    evento(`<div class="linea1">${esc(d.regla)}</div><div class="linea2">${esc(d.src_ip)} · ${esc(d.detalle ?? "")}</div>`, `sev-${d.severidad}`);
    if (activo && d.src_ip === activo.ip) {
      const ms = Math.round(performance.now() - activo.inicio);
      escena.alerta();
      banner(`Alerta <b>${esc(d.regla)}</b> detectada en el flujo ${fmtNum(d.flujos)} · llegó por WebSocket ${fmtNum(ms)} ms después de empezar`);
    }
  });
  const bajaB = on("bloqueos", (d) => {
    evento(`<div class="linea1">${d.activa ? "IP bloqueada" : d.operacion === "DELETE" ? "IP eliminada de la lista" : "IP desbloqueada"}</div><div class="linea2">${esc(d.ip)} · ${esc(d.motivo)}</div>`,
      d.activa ? "bloqueo" : "desbloqueo");
    if (activo && d.ip === activo.ip && d.activa && d.operacion === "INSERT") {
      escena.bloqueo();
      banner(`IP <b>${esc(d.ip)}</b> bloqueada automáticamente · ${esc(d.motivo)}`, "bloqueo");
    }
  });

  return () => { escena.destruir(); cancelAnimationFrame(animProg); bajaA(); bajaB(); };
}
