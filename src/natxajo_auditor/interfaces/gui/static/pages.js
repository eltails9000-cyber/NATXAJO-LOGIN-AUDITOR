/* NATXAJO · páginas. Cada página se registra con su título, su icono y su función render. Los datos
   vienen de la API; las acciones de cambio pasan por confirmación y, si hace falta, por la
   reautenticación de la sesión. */
(() => {
  "use strict";

  const N = window.NATXAJO;
  const orden = [];
  N.paginas = {};

  function registrar(id, definicion) {
    N.paginas[id] = Object.assign({ id }, definicion);
    orden.push(id);
  }

  N.listaPaginas = () => orden.map((id) => N.paginas[id]);

  /* ---- utilidades -------------------------------------------------------------------------- */

  function esSesionCaducada(fallo) {
    return fallo && (fallo.codigo === "sesion" || fallo.codigo === "no_autenticado");
  }

  /* Sondeos ante 429: se espera lo que indica Retry-After (entre 1 y 60 s). Tras esta cantidad de
     reintentos seguidos el sondeo se detiene y la vista ofrece reanudarlo a mano. Nunca hay bucle
     sin pausa. Un 401 detiene el sondeo sin reintentar: la interfaz muestra que la sesión caducó. */
  const REINTENTOS_SONDEO = 5;

  function esperaTrasLimite(fallo) {
    const segundos = Number.isFinite(fallo.esperaSegundos) ? fallo.esperaSegundos : 1;
    return Math.min(Math.max(segundos, 1), 60) * 1000;
  }

  // Un solo clic lanza el seguimiento: el botón se deshabilita al pulsarlo. Así dos clics seguidos
  // no envían dos sondeos a la vez (carrera detectada por la prueba de doble clic).
  function botonReanudar(accion) {
    const boton = N.el("button", { class: "btn", type: "button", text: "Reanudar seguimiento" });
    boton.addEventListener("click", () => {
      boton.disabled = true;
      accion();
    });
    return boton;
  }

  /* Carga datos en una zona. Si llega otra carga mientras tanto, la respuesta antigua se descarta. */
  async function cargarEn(zona, cargador, construir) {
    zona.__carga = (zona.__carga || 0) + 1;
    const turno = zona.__carga;
    N.pintar(zona, N.esqueleto(5));
    try {
      const datos = await cargador();
      if (zona.__carga !== turno) return;
      const nodos = construir(datos);
      // Algunos constructores pintan la zona ellos mismos y no devuelven nada.
      if (nodos !== undefined) N.pintar(zona, nodos);
    } catch (fallo) {
      if (zona.__carga !== turno || esSesionCaducada(fallo)) return;
      N.pintar(zona, [N.alerta("peligro", `No se pudieron cargar los datos. ${fallo.message}`)]);
    }
  }

  /* Ejecuta una acción sencilla y muestra el resultado. Devuelve true si se completó. */
  async function ejecutarSeguro(accion, { exito, titulo }) {
    try {
      const resultado = await accion();
      if (resultado === null) return false;
      if (exito) {
        // titulo y tipo pueden depender del resultado: una operación que completa solo en parte no se muestra como éxito.
        const tipo = exito.tipo ? exito.tipo(resultado) : "ok";
        const tituloAviso = typeof exito.titulo === "function" ? exito.titulo(resultado) : exito.titulo;
        N.aviso(tipo, tituloAviso, exito.detalle ? exito.detalle(resultado) : "");
      }
      return true;
    } catch (fallo) {
      if (esSesionCaducada(fallo)) return false;
      N.aviso("error", titulo || "No se pudo completar la operación", fallo.message);
      return false;
    }
  }

  function cabecera(titulo, descripcion, acciones) {
    return N.cabeceraPagina({ titulo, descripcion, acciones });
  }

  function botonRefrescar(ctx) {
    return N.el("button", { class: "btn", type: "button", onclick: ctx.refrescar }, N.icono("actualizar"), "Actualizar");
  }

  function dato(seccion, leer, respaldo = "—") {
    return seccion && seccion.disponible ? leer(seccion.datos) : respaldo;
  }

  function tonoDeComprobacion(texto) {
    const minusculas = String(texto || "").toLowerCase();
    if (/ok|correct|sano|cumpl/.test(minusculas)) return "ok";
    if (/aviso|advert|pendient/.test(minusculas)) return "aviso";
    if (/error|fall|critic|no cumpl/.test(minusculas)) return "peligro";
    return "";
  }

  function opcionesEmpresa(empresas, incluirTodas) {
    const lista = empresas.map((empresa) => ({ valor: empresa.id, texto: `${empresa.nombre} (${empresa.id})` }));
    return incluirTodas ? [{ valor: "", texto: "Todas las empresas" }, ...lista] : lista;
  }

  async function empresas() {
    if (!N.estado.empresas) {
      const datos = await N.api("GET", "/api/empresas");
      N.estado.empresas = datos.empresas;
    }
    return N.estado.empresas;
  }

  function selectorEmpresa(lista, valor) {
    const plataforma = N.estado.sesion && N.estado.sesion.plataforma;
    return N.campo({
      id: "empresa",
      etiqueta: "Empresa",
      opciones: opcionesEmpresa(lista, plataforma),
      valor: valor || (plataforma ? "" : (lista[0] && lista[0].id) || ""),
      onchange: (evento) => evento.target.form.requestSubmit(),
    });
  }

  function formularioFiltros(campos, alEnviar) {
    const formulario = N.el(
      "form",
      {
        class: "filtros",
        role: "search",
        onsubmit: (evento) => {
          evento.preventDefault();
          alEnviar(Object.fromEntries(new FormData(formulario)));
        },
      },
      campos,
      N.el("button", { class: "btn", type: "submit", text: "Aplicar" })
    );
    return formulario;
  }

  function columnasGenericas(filas) {
    const claves = [...new Set(filas.flatMap((fila) => Object.keys(fila)))].slice(0, 6);
    return claves.map((clave) => ({ clave, titulo: clave }));
  }

  /* Muestra un objeto sin conocer su forma: escalares en una ficha, listas de objetos en tablas. */
  function detalleGenerico(objeto) {
    const escalares = [];
    const tablas = [];
    for (const [clave, valor] of Object.entries(objeto)) {
      if (Array.isArray(valor) && valor.length && valor.every((item) => item && typeof item === "object" && !Array.isArray(item))) {
        tablas.push([clave, valor]);
      } else {
        escalares.push([clave, valor]);
      }
    }
    const nodos = [N.ficha(escalares)];
    for (const [clave, filas] of tablas) {
      nodos.push(N.el("div", { class: "seccion-titulo", text: clave }));
      nodos.push(N.tabla({ id: `gen-${clave}`, columnas: columnasGenericas(filas), filas, buscar: filas.length > 8 }));
    }
    return nodos;
  }

  /* Pide un texto en un diálogo. Resuelve con el texto o con null si se cancela. */
  function pedirTexto({ titulo, etiqueta, ayuda = "", placeholder = "", multilinea = false, maximo = 200, boton }) {
    return new Promise((resolver) => {
      const control = multilinea
        ? N.el("textarea", { id: "pedir-texto", maxlength: String(maximo), placeholder, required: true })
        : N.el("input", { id: "pedir-texto", type: "text", maxlength: String(maximo), placeholder, required: true, autocomplete: "off", spellcheck: "false" });
      const error = N.el("div", { class: "alerta peligro", role: "alert", hidden: true });
      const enviar = () => {
        const valor = control.value.trim();
        if (!valor) {
          error.textContent = "Este campo no puede estar vacío.";
          error.hidden = false;
          return;
        }
        modal.cerrar();
        resolver(valor);
      };
      const modal = N.modal({
        titulo,
        cuerpo: [
          error,
          N.el("div", { class: "campo" }, N.el("label", { for: "pedir-texto", text: etiqueta }), control, ayuda ? N.el("span", { class: "ayuda", text: ayuda }) : null),
        ],
        alCerrar: () => resolver(null),
        pie: (cerrar) => [
          N.el("button", { class: "btn", type: "button", text: "Cancelar", onclick: cerrar }),
          N.el("button", { class: "btn btn-primario", type: "button", text: boton, onclick: enviar }),
        ],
      });
      control.addEventListener("keydown", (evento) => {
        if (evento.key === "Enter" && !multilinea) {
          evento.preventDefault();
          enviar();
        }
      });
    });
  }

  /* ---- Panel ------------------------------------------------------------------------------- */

  function construirPanel(d) {
    const estado = d.estado;
    const plugins = d.plugins;
    const modulos = d.modulos;
    const sesiones = d.sesiones;
    const alertas = d.alertas;
    const gravedad = d.gravedad;
    const tipos = d.tipos;
    const tonoEstado = tonoDeComprobacion(dato(estado, (x) => x.estado, ""));
    const kpis = N.el(
      "div",
      { class: "rejilla-kpi" },
      N.kpi({
        etiqueta: "Estado del sistema",
        valor: dato(estado, (x) => N.texto(x.estado), "Sin acceso"),
        detalle: estado.disponible ? "Último diagnóstico" : "Solo plataforma",
        tono: tonoEstado,
        icono: "mantenimiento",
      }),
      N.kpi({
        etiqueta: "Plugins habilitados",
        valor: dato(plugins, (x) => `${N.numero(x.habilitados)} / ${N.numero(x.total)}`),
        detalle: dato(plugins, (x) => `${N.numero(x.cuarentena)} en cuarentena`, plugins.motivo || ""),
        tono: dato(plugins, (x) => (x.cuarentena ? "aviso" : "ok"), ""),
        icono: "plugins",
      }),
      N.kpi({
        etiqueta: "Módulos habilitados",
        valor: dato(modulos, (x) => `${N.numero(x.habilitados)} / ${N.numero(x.total)}`),
        detalle: dato(modulos, (x) => `${N.numero(x.con_problemas)} con problemas`, modulos.motivo || ""),
        tono: dato(modulos, (x) => (x.con_problemas ? "aviso" : "ok"), ""),
        icono: "modulos",
      }),
      N.kpi({
        etiqueta: "Sesiones activas",
        valor: dato(sesiones, (x) => N.numero(x.activas)),
        detalle: sesiones.disponible ? "Vigentes ahora" : sesiones.motivo || "",
        tono: "info",
        icono: "sesiones",
      }),
      N.kpi({
        etiqueta: "Alertas de gravedad alta",
        valor: alertas.disponible ? N.numero(alertas.datos.length) : "—",
        detalle: alertas.disponible ? `En ${N.numero(d.analizados)} eventos recientes` : alertas.motivo || "",
        tono: alertas.disponible && alertas.datos.length ? "peligro" : "ok",
        icono: "alerta",
      })
    );

    const actividad = N.tabla({
      id: "panel-actividad",
      buscar: false,
      columnas: [
        { clave: "creado", titulo: "Fecha", render: (f) => N.fecha(f.creado) },
        { clave: "tipo", titulo: "Evento", render: (f) => N.el("span", { class: "mono", text: f.tipo }) },
        { clave: "gravedad", titulo: "Gravedad", render: (f) => N.gravedad(f.gravedad), ordenable: false },
        { clave: "actor", titulo: "Actor" },
      ],
      filas: actividad0(d),
      vacio: N.vacio({ icono: "eventos", titulo: "Sin actividad reciente", texto: "Todavía no hay eventos registrados." }),
    });

    const comprobaciones = estado.disponible
      ? N.tabla({
          id: "panel-comprobaciones",
          buscar: false,
          columnas: [
            { clave: "nombre", titulo: "Comprobación" },
            { clave: "estado", titulo: "Estado", render: (f) => N.estadoComprobacion(f.estado) },
            { clave: "detalle", titulo: "Detalle", envolver: true },
          ],
          filas: estado.datos.comprobaciones || [],
        })
      : N.seccionNoDisponible(estado);

    const alertasTabla = alertas.disponible
      ? N.tabla({
          id: "panel-alertas",
          buscar: false,
          columnas: [
            { clave: "creado", titulo: "Fecha", render: (f) => N.fecha(f.creado) },
            { clave: "tipo", titulo: "Evento", render: (f) => N.el("span", { class: "mono", text: f.tipo }) },
            { clave: "actor", titulo: "Actor" },
          ],
          filas: alertas.datos,
          vacio: N.vacio({ icono: "ok", titulo: "Sin alertas", texto: "No hay eventos de gravedad alta recientes." }),
        })
      : N.seccionNoDisponible(alertas);

    const dona = gravedad.disponible
      ? N.dona(
          [
            { etiqueta: "Alta", valor: gravedad.datos.alta || 0, tono: "alta" },
            { etiqueta: "Media", valor: gravedad.datos.media || 0, tono: "media" },
            { etiqueta: "Baja", valor: gravedad.datos.baja || 0, tono: "baja" },
          ],
          { total: d.analizados, etiqueta: "eventos" }
        )
      : N.seccionNoDisponible(gravedad);

    const barras = tipos.disponible && tipos.datos.length
      ? N.barras(tipos.datos.map((item) => ({ etiqueta: item.tipo, valor: item.ocurrencias })))
      : N.vacio({ titulo: "Sin datos", texto: "No hay eventos para resumir." });

    return [
      kpis,
      N.el(
        "div",
        { class: "rejilla principal" },
        N.el(
          "div",
          { class: "columna" },
          N.panel({ titulo: "Actividad reciente", sub: "Últimos eventos registrados", cuerpo: actividad, sinRelleno: true }),
          N.panel({ titulo: "Estado del sistema", sub: "Comprobaciones del diagnóstico", cuerpo: comprobaciones, sinRelleno: estado.disponible })
        ),
        N.el(
          "div",
          { class: "columna" },
          N.panel({ titulo: "Alertas recientes", sub: "Gravedad alta", cuerpo: alertasTabla, sinRelleno: true }),
          N.panel({ titulo: "Eventos por gravedad", cuerpo: dona }),
          N.panel({ titulo: "Eventos más frecuentes", sub: "En el análisis reciente", cuerpo: barras })
        )
      ),
    ];
  }

  function actividad0(d) {
    return d.actividad.disponible ? d.actividad.datos : [];
  }

  registrar("panel", {
    titulo: "Panel",
    icono: "panel",
    descripcion: "Estado de la plataforma, plugins, módulos, sesiones y actividad reciente.",
    render(main, ctx) {
      const zona = N.el("div", { class: "columna" });
      N.pintar(main, [cabecera("Panel", "Resumen del estado de la plataforma y de la actividad reciente.", botonRefrescar(ctx)), zona]);
      cargarEn(zona, () => N.api("GET", "/api/panel"), construirPanel);
    },
  });

  /* ---- Auditoría --------------------------------------------------------------------------- */

  function detalleEvento(fila) {
    const carga = fila.carga && typeof fila.carga === "object" ? Object.entries(fila.carga) : [];
    return [
      N.ficha([
        ["Fecha", N.fecha(fila.creado)],
        ["Evento", N.el("span", { class: "mono", text: fila.tipo })],
        ["Categoría", fila.categoria],
        ["Gravedad", N.gravedad(fila.gravedad)],
        ["Empresa", fila.empresa],
        ["Actor", fila.actor],
        ["Identificador", String(fila.id)],
      ]),
      N.el("div", { class: "seccion-titulo", text: "Datos del evento" }),
      carga.length ? N.ficha(carga) : N.vacio({ titulo: "Sin datos adicionales", texto: "Este evento no lleva datos." }),
    ];
  }

  function vistaEventos(ctx, datos, zonaDetalle) {
    const estado = N.estadoTabla("auditoria-eventos");
    const seleccion = N.estado.seleccion || (N.estado.seleccion = {});
    let tabla = null;
    const filas = datos.eventos;
    const mostrarDetalle = (fila) => {
      seleccion.auditoria = fila ? fila.id : null;
      N.pintar(zonaDetalle, fila ? detalleEvento(fila) : [N.vacio({ icono: "eventos", titulo: "Seleccione un evento", texto: "El detalle aparece aquí." })]);
      if (tabla) tabla.refrescarFilas();
    };
    const q = ctx.query;
    const formulario = formularioFiltros(
      [
        N.campo({ id: "categoria", etiqueta: "Categoría", opciones: [{ valor: "", texto: "Todas" }, { valor: "operativo", texto: "Operativo" }, { valor: "seguridad", texto: "Seguridad" }], valor: q.categoria || "", onchange: (e) => e.target.form.requestSubmit() }),
        N.campo({ id: "gravedad", etiqueta: "Gravedad", opciones: [{ valor: "", texto: "Todas" }, { valor: "alta", texto: "Alta" }, { valor: "media", texto: "Media" }, { valor: "baja", texto: "Baja" }], valor: q.gravedad || "", onchange: (e) => e.target.form.requestSubmit() }),
        N.campo({ id: "tipo", etiqueta: "Tipo contiene", valor: q.tipo || "", placeholder: "p. ej. plugin", autocomplete: "off", ancho: true }),
        N.campo({ id: "limite", etiqueta: "Mostrar", opciones: [{ valor: "50", texto: "50" }, { valor: "200", texto: "200" }, { valor: "500", texto: "500" }], valor: q.limite || "200", onchange: (e) => e.target.form.requestSubmit() }),
      ],
      (valores) => N.ir("auditoria", { tab: "eventos", categoria: valores.categoria, gravedad: valores.gravedad, tipo: (valores.tipo || "").trim(), limite: valores.limite })
    );
    tabla = N.tabla({
      id: "auditoria-eventos",
      columnas: [
        { clave: "creado", titulo: "Fecha", render: (f) => N.fecha(f.creado) },
        { clave: "tipo", titulo: "Evento", render: (f) => N.el("span", { class: "mono", text: f.tipo }) },
        { clave: "categoria", titulo: "Categoría" },
        { clave: "gravedad", titulo: "Gravedad", render: (f) => N.gravedad(f.gravedad) },
        { clave: "empresa", titulo: "Empresa" },
        { clave: "actor", titulo: "Actor" },
      ],
      filas,
      vacio: N.vacio({ icono: "eventos", titulo: "Sin eventos", texto: "Ningún evento coincide con los filtros." }),
      seleccion: {
        activa: (fila) => fila.id === seleccion.auditoria,
        alElegir: mostrarDetalle,
      },
      placeholder: "Buscar en los eventos mostrados…",
    });
    void estado;
    const seleccionado = filas.find((fila) => fila.id === seleccion.auditoria);
    N.pintar(zonaDetalle, seleccionado ? detalleEvento(seleccionado) : [N.vacio({ icono: "eventos", titulo: "Seleccione un evento", texto: "El detalle aparece aquí." })]);
    return [
      N.el("div", { class: "panel-cuerpo" }, formulario),
      N.el(
        "p",
        { class: "muted pie-nota" },
        `Mostrando hasta ${N.numero(filas.length)} eventos de ${N.numero(datos.coincidencias)} coincidencias. Se analizan los ${N.numero(datos.analizados)} más recientes.`
      ),
      N.el("div", { class: "rejilla principal" }, N.panel({ titulo: "Registro", sinRelleno: true, cuerpo: tabla }), N.panel({ titulo: "Detalle", cuerpo: zonaDetalle })),
    ];
  }

  function vistaEvaluaciones(ctx, datos, zonaDetalle) {
    const seleccion = N.estado.seleccion || (N.estado.seleccion = {});
    let tabla = null;
    const mostrar = async (fila) => {
      seleccion.evaluacion = fila.id;
      if (tabla) tabla.refrescarFilas();
      await cargarEn(zonaDetalle, () => N.api("GET", "/api/auditoria/evaluacion", { query: { empresa: fila.empresa, id: fila.id } }), (d) => [
        N.el("div", { class: "seccion-titulo", text: "Evaluación" }),
        ...detalleGenerico(d.evaluacion),
      ]);
    };
    tabla = N.tabla({
      id: "auditoria-evaluaciones",
      columnas: [
        { clave: "inicio", titulo: "Inicio", render: (f) => N.fecha(f.inicio) },
        { clave: "empresa", titulo: "Empresa" },
        { clave: "usuario", titulo: "Usuario" },
        { clave: "perfil", titulo: "Perfil" },
        { clave: "riesgo", titulo: "Riesgo", render: (f) => N.gravedad(f.riesgo === "critico" ? "alta" : f.riesgo === "alto" ? "alta" : f.riesgo === "medio" ? "media" : "baja") },
        { clave: "cumple", titulo: "Cumple" },
        { clave: "no_cumple", titulo: "No cumple" },
      ],
      filas: datos.evaluaciones,
      vacio: N.vacio({ icono: "auditoria", titulo: "Sin evaluaciones", texto: "Todavía no se ha registrado ninguna evaluación." }),
      seleccion: { activa: (fila) => fila.id === seleccion.evaluacion, alElegir: mostrar },
    });
    N.pintar(zonaDetalle, [N.vacio({ icono: "auditoria", titulo: "Seleccione una evaluación", texto: "Verá aquí sus resultados." })]);
    return [
      N.el("div", { class: "rejilla principal" }, N.panel({ titulo: "Evaluaciones", sub: "Resultados de cumplimiento", sinRelleno: true, cuerpo: tabla }), N.panel({ titulo: "Resultados", cuerpo: zonaDetalle })),
    ];
  }

  registrar("auditoria", {
    titulo: "Auditoría",
    icono: "auditoria",
    descripcion: "Registro de eventos y evaluaciones de cumplimiento. Solo lectura.",
    render(main, ctx) {
      const pestana = ctx.query.tab === "evaluaciones" ? "evaluaciones" : "eventos";
      const zona = N.el("div", { class: "columna" });
      const zonaContenido = N.el("div", { class: "columna" });
      const zonaDetalle = N.el("div", { class: "columna" });
      N.pintar(main, [
        cabecera("Auditoría", "Revise los eventos registrados y las evaluaciones de cumplimiento. Esta sección no modifica nada.", botonRefrescar(ctx)),
        N.pestanas(
          [
            { id: "eventos", titulo: "Registro de eventos" },
            { id: "evaluaciones", titulo: "Evaluaciones" },
          ],
          pestana,
          (id) => N.ir("auditoria", { tab: id })
        ),
        zona,
      ]);
      N.pintar(zona, [zonaContenido]);
      if (pestana === "eventos") {
        cargarEn(
          zonaContenido,
          async () => {
            const q = ctx.query;
            const datos = await N.api("GET", "/api/auditoria/eventos", {
              query: { categoria: q.categoria, gravedad: q.gravedad, tipo: q.tipo, empresa: q.empresa, limite: q.limite || "200" },
            });
            return datos;
          },
          (datos) => vistaEventos(ctx, datos, zonaDetalle)
        );
      } else {
        cargarEn(zonaContenido, () => N.api("GET", "/api/auditoria/evaluaciones"), (datos) => vistaEvaluaciones(ctx, datos, zonaDetalle));
      }
    },
  });

  /* ---- Usuarios ---------------------------------------------------------------------------- */

  function detalleCuenta(d) {
    const cuenta = d.cuenta;
    return [
      N.ficha([
        ["Usuario", cuenta.usuario],
        ["Estado", N.estadoCuenta(cuenta.estado)],
        ["Empresa", cuenta.empresa],
        ["Sesiones activas", N.numero(d.sesiones_activas)],
      ]),
      N.el("div", { class: "seccion-titulo", text: "Roles" }),
      N.chips(cuenta.roles),
      N.el("div", { class: "seccion-titulo", text: `Permisos efectivos (${N.numero(d.permisos.length)})` }),
      d.permisos.length
        ? N.el("div", { class: "chips" }, d.permisos.slice(0, 200).map((permiso) => N.el("span", { class: "chip", text: permiso })))
        : N.vacio({ titulo: "Sin permisos", texto: "La cuenta no tiene permisos efectivos." }),
    ];
  }

  /* Recuperaciones de contraseña. Autorizarlas exige permiso de administración de cuentas, confirmación y
     reautenticación. El código se muestra una sola vez en su propia zona: la lista se recarga sin borrarlo. */
  const MINUTOS_CODIGO = [5, 15, 30, 60];
  const MINUTOS_POR_DEFECTO = 15;

  function mostrarCodigoRecuperacion(zona, emitido) {
    const copiar = async () => {
      try {
        await navigator.clipboard.writeText(emitido.codigo);
        N.aviso("ok", "Código copiado", "");
      } catch (_fallo) {
        N.aviso("aviso", "No se pudo copiar", "Seleccione el código y cópielo a mano.");
      }
    };
    N.pintar(zona, [
      N.el(
        "section",
        { class: "codigo-recuperacion", "aria-labelledby": "codigo-recuperacion-titulo", role: "status" },
        N.el("h3", { id: "codigo-recuperacion-titulo", text: `Código para ${emitido.usuario}` }),
        N.el("p", {
          class: "muted",
          text: `Caduca el ${N.fecha(emitido.caduca)}. Se muestra una sola vez: entréguelo ahora, solo a esa persona. Si se pierde, rechace la solicitud y pida otra.`,
        }),
        N.el("code", { class: "codigo-valor mono", text: emitido.codigo }),
        N.el(
          "div",
          { class: "acciones-fila" },
          N.el("button", { class: "btn", type: "button", text: "Copiar código", onclick: copiar }),
          N.el("button", { class: "btn", type: "button", text: "Ocultar código", onclick: () => N.pintar(zona, []) })
        )
      ),
    ]);
  }

  function cargarRecuperaciones(zona, zonaCodigo, empresa) {
    const recargar = () => cargarRecuperaciones(zona, zonaCodigo, empresa);

    const autorizar = async (fila, minutos) => {
      let emitido = null;
      const hecho = await ejecutarSeguro(
        async () => {
          emitido = await N.accionCritica(
            (confirmado) =>
              N.api("POST", "/api/acciones/recuperaciones/aprobar", {
                cuerpo: { solicitud: fila.solicitud, minutos, confirmado },
              }),
            {
              titulo: `Autorizar la recuperación de ${fila.usuario}`,
              texto: "Se creará un código de un solo uso para esta cuenta. Quedará registrado quién lo autorizó. Entréguelo por un canal seguro y solo a la persona titular.",
              etiqueta: "Autorizar recuperación",
            }
          );
          return emitido;
        },
        { exito: { titulo: "Recuperación autorizada", detalle: () => fila.usuario }, titulo: "No se autorizó la recuperación" }
      );
      if (hecho && emitido) mostrarCodigoRecuperacion(zonaCodigo, emitido);
      if (hecho) recargar();
    };

    const revocar = async (fila) => {
      const hecho = await ejecutarSeguro(
        () =>
          N.accionCritica(
            (confirmado) => N.api("POST", "/api/acciones/recuperaciones/rechazar", { cuerpo: { solicitud: fila.solicitud, confirmado } }),
            {
              titulo: `Cerrar la solicitud de ${fila.usuario}`,
              texto: "El código deja de valer y la solicitud queda cerrada. No se puede reabrir: habrá que pedir otra.",
              etiqueta: "Cerrar solicitud",
            }
          ),
        { exito: { titulo: "Solicitud cerrada", detalle: () => fila.usuario }, titulo: "No se pudo cerrar la solicitud" }
      );
      if (hecho) recargar();
    };

    cargarEn(
      zona,
      () => N.api("GET", "/api/recuperaciones", { query: { empresa } }),
      (datos) => {
        const filas = datos.solicitudes;
        const acciones = (fila) => {
          const selector = N.el("select", { "aria-label": `Caducidad del código para ${fila.usuario}` },
            ...MINUTOS_CODIGO.map((minutos) => N.el("option", { value: String(minutos), text: `${minutos} min` })));
          selector.value = String(MINUTOS_POR_DEFECTO);
          const botones = [];
          // La caducidad se elige al autorizar: con el código ya emitido, el selector no haría nada.
          if (fila.estado === "pendiente") {
            botones.push(selector, N.el("button", { class: "btn btn-primario", type: "button", text: "Autorizar (crítica)", onclick: () => autorizar(fila, Number(selector.value)) }));
          }
          if (fila.estado === "pendiente" || fila.estado === "aprobada") {
            botones.push(N.el("button", { class: "btn btn-peligro", type: "button", text: fila.estado === "aprobada" ? "Revocar código (crítica)" : "Rechazar (crítica)", onclick: () => revocar(fila) }));
          }
          return N.el("div", { class: "acciones-fila" }, ...botones);
        };
        return [
          datos.aviso_propio
            ? N.alerta("aviso", `${datos.aviso_propio} Genérela en la terminal de NATXAJO, con la opción 38.`)
            : null,
          N.panel({
            titulo: "Recuperaciones de contraseña",
            sub: filas.length ? `${filas.length} ${filas.length === 1 ? "abierta" : "abiertas"}` : "",
            sinRelleno: true,
            cuerpo: filas.length
              ? N.el("div", { class: "recuperaciones-lista" }, N.tabla({
                  id: "recuperaciones-abiertas",
                  columnas: [
                    { clave: "usuario", titulo: "Usuario" },
                    { clave: "estado", titulo: "Estado", render: (f) => N.badge(f.estado, f.estado === "aprobada" ? "ok" : "aviso") },
                    { clave: "solicitada", titulo: "Solicitada", texto: (f) => f.solicitada, render: (f) => N.fecha(f.solicitada) },
                    { clave: "aprobada_por", titulo: "Autorizada por", texto: (f) => f.aprobada_por || "", render: (f) => f.aprobada_por || "—" },
                    { clave: "decision", titulo: "Decisión", texto: () => "", render: acciones },
                  ],
                  filas,
                  vacio: N.vacio({ icono: "candado", titulo: "Sin solicitudes", texto: "No hay recuperaciones abiertas en el ámbito elegido." }),
                }))
              : N.vacio({ icono: "candado", titulo: "Sin solicitudes", texto: "Cuando un usuario pida recuperar su contraseña, aparecerá aquí." }),
          }),
        ];
      }
    );
  }

  registrar("usuarios", {
    titulo: "Usuarios",
    icono: "usuarios",
    descripcion: "Cuentas, roles y permisos efectivos. Las altas y los cambios se hacen desde la terminal; aquí se autorizan las recuperaciones de contraseña.",
    render(main, ctx) {
      const zonaLista = N.el("div", { class: "columna" });
      const zonaDetalle = N.el("div", { class: "columna" });
      const zonaRecuperaciones = N.el("div", { class: "columna" });
      const zonaCodigo = N.el("div");
      const seleccion = N.estado.seleccion || (N.estado.seleccion = {});
      N.pintar(main, [
        cabecera("Usuarios y permisos", "Cuentas de la plataforma y de cada empresa, con sus roles y permisos efectivos.", botonRefrescar(ctx)),
        zonaCodigo,
        zonaRecuperaciones,
        zonaLista,
      ]);
      const empresaElegida = ctx.query.empresa || "";
      cargarRecuperaciones(zonaRecuperaciones, zonaCodigo, empresaElegida);
      cargarEn(
        zonaLista,
        async () => {
          const [cuentas, lista] = await Promise.all([
            N.api("GET", "/api/usuarios", { query: { empresa: empresaElegida } }),
            empresas(),
          ]);
          return { cuentas, lista };
        },
        ({ cuentas, lista }) => {
          let tabla = null;
          const elegir = (fila) => {
            seleccion.usuario = fila.usuario;
            if (tabla) tabla.refrescarFilas();
            cargarEn(zonaDetalle, () => N.api("GET", "/api/usuarios/detalle", { query: { usuario: fila.usuario } }), (d) => detalleCuenta(d));
          };
          tabla = N.tabla({
            id: "usuarios-cuentas",
            columnas: [
              { clave: "usuario", titulo: "Usuario" },
              { clave: "estado", titulo: "Estado", render: (f) => N.estadoCuenta(f.estado) },
              { clave: "roles", titulo: "Roles", texto: (f) => f.roles.join(" "), render: (f) => N.chips(f.roles) },
              { clave: "empresa", titulo: "Empresa" },
            ],
            filas: cuentas.cuentas,
            vacio: N.vacio({ icono: "usuarios", titulo: "Sin cuentas", texto: "No hay cuentas en el ámbito elegido." }),
            seleccion: { activa: (fila) => fila.usuario === seleccion.usuario, alElegir: elegir },
          });
          const filtro = formularioFiltros([selectorEmpresa(lista, empresaElegida)], (valores) => N.ir("usuarios", { empresa: valores.empresa }));
          N.pintar(zonaDetalle, [N.vacio({ icono: "usuarios", titulo: "Seleccione una cuenta", texto: "Verá sus roles, permisos y sesiones." })]);
          const detalleInicial = cuentas.cuentas.find((fila) => fila.usuario === seleccion.usuario);
          if (detalleInicial) elegir(detalleInicial);
          N.pintar(zonaLista, [
            N.el("div", { class: "panel-cuerpo" }, filtro),
            N.el("div", { class: "rejilla principal" }, N.panel({ titulo: "Cuentas", sinRelleno: true, cuerpo: tabla }), N.panel({ titulo: "Detalle de la cuenta", cuerpo: zonaDetalle })),
          ]);
        }
      );
    },
  });

  /* ---- Sesiones ---------------------------------------------------------------------------- */

  function claveSesion(fila) {
    return `${fila.usuario}|${fila.creada}`;
  }

  registrar("sesiones", {
    titulo: "Sesiones",
    icono: "sesiones",
    descripcion: "Sesiones vigentes. Vista de solo lectura: la revocación no está disponible en la interfaz.",
    render(main, ctx) {
      const zona = N.el("div", { class: "columna" });
      const zonaDetalle = N.el("div", { class: "columna" });
      const seleccion = N.estado.seleccion || (N.estado.seleccion = {});
      N.pintar(main, [cabecera("Sesiones", "Sesiones vigentes de la plataforma y de cada empresa. La revocación todavía no está disponible en esta interfaz.", botonRefrescar(ctx)), zona]);
      const empresaElegida = ctx.query.empresa || "";
      cargarEn(
        zona,
        async () => ({ sesiones: await N.api("GET", "/api/sesiones", { query: { empresa: empresaElegida } }), lista: await empresas() }),
        ({ sesiones, lista }) => {
          let tabla = null;
          const elegir = (fila) => {
            seleccion.sesion = claveSesion(fila);
            if (tabla) tabla.refrescarFilas();
            N.pintar(zonaDetalle, [
              N.ficha([
                ["Usuario", fila.usuario],
                ["Empresa", fila.empresa],
                ["Creada", N.fecha(fila.creada)],
                ["Última actividad", N.fecha(fila.ultima_actividad)],
                ["Expira", N.fecha(fila.expira)],
                ["Reautenticada", fila.reautenticada ? N.badge("Sí", "azul") : N.badge("No", "neutro")],
              ]),
              N.el("p", { class: "ayuda muted", text: "Las sesiones caducan por inactividad a los 15 minutos y, como máximo, a las 8 horas." }),
            ]);
          };
          tabla = N.tabla({
            id: "sesiones-lista",
            columnas: [
              { clave: "usuario", titulo: "Usuario" },
              { clave: "empresa", titulo: "Empresa" },
              { clave: "creada", titulo: "Creada", render: (f) => N.fecha(f.creada) },
              { clave: "ultima_actividad", titulo: "Última actividad", render: (f) => N.fecha(f.ultima_actividad) },
              { clave: "expira", titulo: "Expira", render: (f) => N.fecha(f.expira) },
              { clave: "reautenticada", titulo: "Reautenticada", render: (f) => (f.reautenticada ? N.badge("Sí", "azul") : N.badge("No", "neutro")) },
            ],
            filas: sesiones.sesiones,
            vacio: N.vacio({ icono: "sesiones", titulo: "Sin sesiones activas", texto: "No hay sesiones vigentes en el ámbito elegido." }),
            seleccion: { activa: (fila) => claveSesion(fila) === seleccion.sesion, alElegir: elegir },
          });
          const filtro = formularioFiltros([selectorEmpresa(lista, empresaElegida)], (valores) => N.ir("sesiones", { empresa: valores.empresa }));
          N.pintar(zonaDetalle, [N.vacio({ icono: "sesiones", titulo: "Seleccione una sesión", texto: "Verá aquí su estado." })]);
          N.pintar(zona, [
            N.el("div", { class: "panel-cuerpo" }, filtro),
            N.el("div", { class: "rejilla principal" }, N.panel({ titulo: "Sesiones vigentes", sub: `${N.numero(sesiones.sesiones.length)} en la lista`, sinRelleno: true, cuerpo: tabla }), N.panel({ titulo: "Estado de la sesión", cuerpo: zonaDetalle })),
          ]);
        }
      );
    },
  });

  /* ---- Plugins ----------------------------------------------------------------------------- */

  function abrirCuarentena(plugin, alHecho) {
    const motivo = N.el("textarea", { id: "motivo", maxlength: "200", required: true, placeholder: "Por qué se pone el plugin en cuarentena" });
    const error = N.el("div", { class: "alerta peligro", role: "alert", hidden: true });
    let modal = null;
    const enviar = async () => {
      const texto = motivo.value.trim();
      if (!texto) {
        error.textContent = "Escriba un motivo.";
        error.hidden = false;
        return;
      }
      try {
        const resultado = await N.api("POST", "/api/acciones/plugins/cuarentena", { cuerpo: { plugin_id: plugin.id, motivo: texto } });
        modal.cerrar();
        N.aviso("ok", "Plugin en cuarentena", `${plugin.id}. Deshabilitados: ${resultado.deshabilitados.length}`);
        alHecho();
      } catch (fallo) {
        if (esSesionCaducada(fallo)) return;
        error.textContent = fallo.message;
        error.hidden = false;
      }
    };
    modal = N.modal({
      titulo: `Poner en cuarentena: ${plugin.id}`,
      cuerpo: [
        N.el("p", { class: "muted", text: "La cuarentena deshabilita el plugin y los que dependen de él. No ejecuta ni borra nada." }),
        error,
        N.el("div", { class: "campo" }, N.el("label", { for: "motivo", text: "Motivo" }), motivo, N.el("span", { class: "ayuda", text: "De 1 a 200 caracteres." })),
      ],
      pie: (cerrar) => [
        N.el("button", { class: "btn", type: "button", text: "Cancelar", onclick: cerrar }),
        N.el("button", { class: "btn btn-peligro", type: "button", text: "Poner en cuarentena", onclick: enviar }),
      ],
    });
  }

  registrar("plugins", {
    titulo: "Plugins",
    icono: "plugins",
    descripcion: "Estado, versiones y cuarentena de los plugins instalados.",
    render(main, ctx) {
      const zona = N.el("div", { class: "columna" });
      N.pintar(main, [
        cabecera(
          "Plugins",
          "Estado, versiones y cuarentena. Los cambios de versión y la liberación de la cuarentena son operaciones críticas. Instalar y habilitar plugins todavía no está disponible en esta interfaz ni en la terminal.",
          botonRefrescar(ctx)
        ),
        zona,
      ]);
      cargarEn(zona, () => N.api("GET", "/api/plugins"), (datos) => vistaPlugins(ctx, datos));
    },
  });

  function vistaPlugins(ctx, datos) {
    const seleccion = N.estado.seleccion || (N.estado.seleccion = {});
    const zonaDetalle = N.el("div", { class: "columna" });
    let tabla = null;
    const acciones = (plugin) => {
      const refrescar = () => ctx.refrescar();
      return N.el(
        "div",
        { class: "columna" },
        N.el("button", { class: "btn", type: "button", onclick: () => abrirCuarentena(plugin, refrescar), text: "Poner en cuarentena" }),
        N.el("button", {
          class: "btn btn-peligro",
          type: "button",
          disabled: !plugin.cuarentena,
          text: "Liberar cuarentena (crítica)",
          onclick: async () => {
            await ejecutarSeguro(
              () => N.accionCritica((confirmado) => N.api("POST", "/api/acciones/plugins/liberar", { cuerpo: { plugin_id: plugin.id, confirmado } }), {
                titulo: `Liberar la cuarentena de ${plugin.id}`,
                texto: "Liberar la cuarentena no habilita el plugin. Habilitarlo es una operación aparte.",
                etiqueta: "Liberar cuarentena",
              }),
              { exito: { titulo: "Cuarentena liberada", detalle: () => plugin.id }, titulo: "No se liberó la cuarentena" }
            );
            refrescar();
          },
        }),
        N.el("button", {
          class: "btn btn-peligro",
          type: "button",
          text: "Actualizar desde carpeta (crítica)",
          disabled: plugin.habilitado,
          onclick: async () => {
            const carpeta = await pedirTexto({
              titulo: `Actualizar ${plugin.id}`,
              etiqueta: "Carpeta del paquete firmado",
              ayuda: "La versión nueva debe ser mayor, del mismo editor y el plugin debe estar deshabilitado.",
              placeholder: "Ruta completa de la carpeta",
              maximo: 500,
              boton: "Continuar",
            });
            if (!carpeta) return;
            await ejecutarSeguro(
              () => N.accionCritica((confirmado) => N.api("POST", "/api/acciones/plugins/actualizar", { cuerpo: { carpeta, confirmado } }), {
                titulo: `Actualizar ${plugin.id}`,
                texto: "La versión anterior queda conservada para revertir. El plugin queda deshabilitado.",
                etiqueta: "Actualizar",
              }),
              { exito: { titulo: "Plugin actualizado", detalle: (r) => `${r.plugin} · versión ${r.version}` }, titulo: "No se actualizó el plugin" }
            );
            refrescar();
          },
        }),
        N.el("button", {
          class: "btn btn-peligro",
          type: "button",
          disabled: !plugin.version_anterior,
          text: "Revertir a la versión anterior (crítica)",
          onclick: async () => {
            await ejecutarSeguro(
              () => N.accionCritica((confirmado) => N.api("POST", "/api/acciones/plugins/revertir", { cuerpo: { plugin_id: plugin.id, confirmado } }), {
                titulo: `Revertir ${plugin.id}`,
                texto: `Vuelve a la versión ${plugin.version_anterior}. Revertir otra vez devuelve la versión actual.`,
                etiqueta: "Revertir",
              }),
              { exito: { titulo: "Versión revertida", detalle: (r) => `${r.plugin} · versión ${r.version}` }, titulo: "No se revirtió el plugin" }
            );
            refrescar();
          },
        })
      );
    };
    const mostrarDetalle = (plugin) => {
      seleccion.plugin = plugin.id;
      if (tabla) tabla.refrescarFilas();
      N.pintar(zonaDetalle, [
        N.ficha([
          ["Plugin", plugin.id],
          ["Versión", plugin.version],
          ["Estado", N.estadoPlugin(plugin)],
          ["Versión anterior", plugin.version_anterior],
          ["Editor", plugin.editor],
          ["Confianza", plugin.confianza],
          ["Revisión aprobada", plugin.revision_aprobada],
          ["Integridad (SHA-256)", N.el("span", { class: "mono", text: plugin.integridad })],
        ]),
        N.el("div", { class: "seccion-titulo", text: "Dependencias" }),
        N.chips(plugin.dependencias),
        N.el("div", { class: "seccion-titulo", text: "Operaciones" }),
        acciones(plugin),
      ]);
    };
    tabla = N.tabla({
      id: "plugins-lista",
      columnas: [
        { clave: "id", titulo: "Plugin", render: (f) => N.el("span", { class: "mono", text: f.id }) },
        { clave: "version", titulo: "Versión" },
        { clave: "estado", titulo: "Estado", valor: (f) => (f.cuarentena ? 2 : f.habilitado ? 1 : 0), render: (f) => N.estadoPlugin(f) },
        { clave: "editor", titulo: "Editor", envolver: false },
        { clave: "confianza", titulo: "Confianza" },
        { clave: "version_anterior", titulo: "Anterior" },
      ],
      filas: datos.plugins,
      vacio: N.vacio({ icono: "plugins", titulo: "Sin plugins", texto: "No hay plugins instalados." }),
      seleccion: { activa: (fila) => fila.id === seleccion.plugin, alElegir: mostrarDetalle },
    });
    const resumen = datos.resumen;
    const lista = [
      N.el(
        "div",
        { class: "rejilla-kpi" },
        N.kpi({ etiqueta: "Instalados", valor: N.numero(resumen.total), icono: "plugins" }),
        N.kpi({ etiqueta: "Habilitados", valor: N.numero(resumen.habilitados), tono: "ok", icono: "ok" }),
        N.kpi({ etiqueta: "En cuarentena", valor: N.numero(resumen.cuarentena), tono: resumen.cuarentena ? "peligro" : "", icono: "seguridad" })
      ),
      N.el("div", { class: "rejilla principal" }, N.panel({ titulo: "Catálogo", sinRelleno: true, cuerpo: tabla }), N.panel({ titulo: "Detalle y operaciones", cuerpo: zonaDetalle })),
    ];
    const elegido = datos.plugins.find((plugin) => plugin.id === seleccion.plugin);
    N.pintar(zonaDetalle, [N.vacio({ icono: "plugins", titulo: "Seleccione un plugin", texto: "Verá sus datos y las operaciones disponibles." })]);
    if (elegido) mostrarDetalle(elegido);
    return lista;
  }

  /* ---- Módulos ----------------------------------------------------------------------------- */

  registrar("modulos", {
    titulo: "Módulos",
    icono: "modulos",
    descripcion: "Módulos instalados, dependencias y problemas. Habilitar o deshabilitar es una operación crítica.",
    render(main, ctx) {
      const zona = N.el("div", { class: "columna" });
      N.pintar(main, [cabecera("Módulos", "Módulos instalados, con sus dependencias, permisos y problemas detectados.", botonRefrescar(ctx)), zona]);
      cargarEn(zona, () => N.api("GET", "/api/modulos"), (datos) => vistaModulos(ctx, datos));
    },
  });

  function vistaModulos(ctx, datos) {
    const seleccion = N.estado.seleccion || (N.estado.seleccion = {});
    const zonaDetalle = N.el("div", { class: "columna" });
    let tabla = null;
    const cambiar = async (modulo, habilitar) => {
      const operacion = habilitar ? "habilitar" : "deshabilitar";
      await ejecutarSeguro(
        () => N.accionCritica((confirmado) => N.api("POST", `/api/acciones/modulos/${operacion}`, { cuerpo: { modulo_id: modulo.id, confirmado } }), {
          titulo: `${habilitar ? "Habilitar" : "Deshabilitar"} ${modulo.id}`,
          texto: habilitar ? "Habilitar un módulo amplía lo que puede hacer la plataforma." : "Deshabilitar un módulo lo retira de la plataforma.",
          etiqueta: habilitar ? "Habilitar" : "Deshabilitar",
        }),
        { exito: { titulo: habilitar ? "Módulo habilitado" : "Módulo deshabilitado", detalle: () => modulo.id }, titulo: "No se cambió el módulo" }
      );
      ctx.refrescar();
    };
    const mostrarDetalle = (modulo) => {
      seleccion.modulo = modulo.id;
      if (tabla) tabla.refrescarFilas();
      N.pintar(zonaDetalle, [
        N.ficha([
          ["Módulo", modulo.id],
          ["Nombre", modulo.nombre],
          ["Versión", modulo.version],
          ["Estado", N.estadoModulo(modulo)],
          ["Descripción", modulo.descripcion],
        ]),
        N.el("div", { class: "seccion-titulo", text: "Requiere" }),
        N.chips(modulo.requiere),
        N.el("div", { class: "seccion-titulo", text: "Permisos" }),
        N.chips(modulo.permisos),
        N.el("div", { class: "seccion-titulo", text: "Problemas" }),
        modulo.problemas.length ? N.el("ul", { class: "lista-simple" }, modulo.problemas.map((p) => N.el("li", null, N.icono("alerta"), N.el("span", { text: p })))) : N.el("span", { class: "muted", text: "Ninguno" }),
        N.el("div", { class: "seccion-titulo", text: "Operaciones" }),
        N.el(
          "div",
          { class: "columna" },
          modulo.habilitado
            ? N.el("button", { class: "btn btn-peligro", type: "button", text: "Deshabilitar (crítica)", onclick: () => cambiar(modulo, false) })
            : N.el("button", { class: "btn btn-peligro", type: "button", text: "Habilitar (crítica)", onclick: () => cambiar(modulo, true) })
        ),
      ]);
    };
    tabla = N.tabla({
      id: "modulos-lista",
      columnas: [
        { clave: "id", titulo: "Módulo", render: (f) => N.el("span", { class: "mono", text: f.id }) },
        { clave: "version", titulo: "Versión" },
        { clave: "estado", titulo: "Estado", valor: (f) => (f.habilitado ? 1 : 0), render: (f) => N.estadoModulo(f) },
        { clave: "requiere", titulo: "Requiere", texto: (f) => f.requiere.length, render: (f) => N.numero(f.requiere.length) },
        { clave: "permisos", titulo: "Permisos", texto: (f) => f.permisos.length, render: (f) => N.numero(f.permisos.length) },
      ],
      filas: datos.modulos,
      vacio: N.vacio({ icono: "modulos", titulo: "Sin módulos", texto: "No hay módulos en la carpeta modules/." }),
      seleccion: { activa: (fila) => fila.id === seleccion.modulo, alElegir: mostrarDetalle },
    });
    const resumen = datos.resumen;
    const lista = [
      N.el(
        "div",
        { class: "rejilla-kpi" },
        N.kpi({ etiqueta: "Instalados", valor: N.numero(resumen.total), icono: "modulos" }),
        N.kpi({ etiqueta: "Habilitados", valor: N.numero(resumen.habilitados), tono: "ok", icono: "ok" }),
        N.kpi({ etiqueta: "Con problemas", valor: N.numero(resumen.con_problemas), tono: resumen.con_problemas ? "aviso" : "", icono: "alerta" })
      ),
      N.el("div", { class: "rejilla principal" }, N.panel({ titulo: "Catálogo", sinRelleno: true, cuerpo: tabla }), N.panel({ titulo: "Detalle y operaciones", cuerpo: zonaDetalle })),
    ];
    const elegido = datos.modulos.find((modulo) => modulo.id === seleccion.modulo);
    N.pintar(zonaDetalle, [N.vacio({ icono: "modulos", titulo: "Seleccione un módulo", texto: "Verá sus dependencias y problemas." })]);
    if (elegido) mostrarDetalle(elegido);
    return lista;
  }

  /* ---- Reportes ---------------------------------------------------------------------------- */

  function abrirGenerarInforme(lista, alHecho) {
    const formatos = ["json", "csv", "html", "txt"];
    const selectEmpresa = N.campo({
      id: "empresa",
      etiqueta: "Empresa",
      opciones: opcionesEmpresa(lista, false),
      valor: lista[0] ? lista[0].id : "",
    });
    const selectEvaluacion = N.campo({ id: "evaluacion", etiqueta: "Evaluación", opciones: [{ valor: "", texto: "Cargando…" }] });
    const selectFormato = N.campo({ id: "formato", etiqueta: "Formato", opciones: formatos.map((f) => ({ valor: f, texto: f.toUpperCase() })), valor: "html" });
    const error = N.el("div", { class: "alerta peligro", role: "alert", hidden: true });
    const empresaSelect = selectEmpresa.querySelector("select");
    const evaluacionSelect = selectEvaluacion.querySelector("select");
    let modal = null;
    const cargarEvaluaciones = async () => {
      evaluacionSelect.replaceChildren(N.el("option", { value: "", text: "Cargando…" }));
      try {
        const datos = await N.api("GET", "/api/auditoria/evaluaciones", { query: { empresa: empresaSelect.value } });
        const opciones = datos.evaluaciones.map((e) => N.el("option", { value: e.id, text: `${N.fecha(e.inicio)} · ${e.usuario} · ${e.perfil}` }));
        evaluacionSelect.replaceChildren(...(opciones.length ? opciones : [N.el("option", { value: "", text: "Sin evaluaciones" })]));
      } catch (fallo) {
        if (esSesionCaducada(fallo)) return;
        error.textContent = fallo.message;
        error.hidden = false;
      }
    };
    empresaSelect.addEventListener("change", cargarEvaluaciones);
    const enviar = async () => {
      if (!evaluacionSelect.value) {
        error.textContent = "Elija una evaluación.";
        error.hidden = false;
        return;
      }
      try {
        const datos = await N.api("POST", "/api/acciones/informes/exportar", {
          cuerpo: { empresa: empresaSelect.value, evaluacion: evaluacionSelect.value, formato: selectFormato.querySelector("select").value },
        });
        modal.cerrar();
        N.aviso("ok", "Informe generado", `Formato ${datos.informe.formato || ""}`.trim());
        alHecho();
      } catch (fallo) {
        if (esSesionCaducada(fallo)) return;
        error.textContent = fallo.message;
        error.hidden = false;
      }
    };
    modal = N.modal({
      titulo: "Generar informe",
      cuerpo: [
        N.el("p", { class: "muted", text: "El informe se genera a partir de una evaluación ya registrada." }),
        error,
        selectEmpresa,
        selectEvaluacion,
        selectFormato,
      ],
      pie: (cerrar) => [
        N.el("button", { class: "btn", type: "button", text: "Cancelar", onclick: cerrar }),
        N.el("button", { class: "btn btn-primario", type: "button", text: "Generar", onclick: enviar }),
      ],
    });
    cargarEvaluaciones();
  }

  registrar("reportes", {
    titulo: "Reportes",
    icono: "reportes",
    descripcion: "Historial de informes y su verificación. Los informes se generan a partir de evaluaciones existentes.",
    render(main, ctx) {
      const zona = N.el("div", { class: "columna" });
      const zonaDetalle = N.el("div", { class: "columna" });
      const seleccion = N.estado.seleccion || (N.estado.seleccion = {});
      const empresaElegida = ctx.query.empresa || "";
      N.pintar(main, [
        cabecera("Reportes", "Historial de informes exportados. Puede verificar su integridad y generar nuevos informes.", N.el("div", { class: "acciones" }, botonRefrescar(ctx))),
        zona,
      ]);
      cargarEn(
        zona,
        async () => ({ informes: await N.api("GET", "/api/informes", { query: { empresa: empresaElegida } }), lista: await empresas() }),
        ({ informes, lista }) => {
          let tabla = null;
          const verificarBoton = N.el("button", {
            class: "btn",
            type: "button",
            text: "Verificar informes",
            onclick: async () => {
              const empresa = empresaElegida || (lista[0] && lista[0].id) || "";
              try {
                const resultado = await N.api("POST", "/api/acciones/informes/verificar", { cuerpo: { empresa } });
                N.pintar(zonaDetalle, [
                  N.el("div", { class: "seccion-titulo", text: "Resultado de la verificación" }),
                  ...detalleGenerico({ verificacion: resultado.verificacion }),
                ]);
                N.aviso("ok", "Verificación completada", N.numero(resultado.verificacion.length) + " registros revisados");
              } catch (fallo) {
                if (!esSesionCaducada(fallo)) N.aviso("error", "No se pudo verificar", fallo.message);
              }
            },
          });
          const generarBoton = N.el("button", { class: "btn btn-primario", type: "button", text: "Generar informe", onclick: () => abrirGenerarInforme(lista, () => ctx.refrescar()) });
          const acciones = N.el("div", { class: "acciones" }, verificarBoton, generarBoton);
          tabla = N.tabla({
            id: "informes-lista",
            columnas: [
              { clave: "creado", titulo: "Creado", render: (f) => N.fecha(f.creado) },
              { clave: "empresa", titulo: "Empresa" },
              { clave: "evaluacion", titulo: "Evaluación", render: (f) => N.el("span", { class: "mono", text: f.evaluacion }) },
              { clave: "formato", titulo: "Formato", render: (f) => N.el("span", { class: "chip", text: String(f.formato).toUpperCase() }) },
              { clave: "usuario", titulo: "Usuario" },
              { clave: "bytes", titulo: "Tamaño", render: (f) => N.texto(f.bytes ? `${N.numero(f.bytes)} B` : "—") },
            ],
            filas: informes.informes,
            vacio: N.vacio({ icono: "reportes", titulo: "Sin informes", texto: "Todavía no se ha exportado ningún informe." }),
            seleccion: {
              activa: (fila) => fila.id === seleccion.informe,
              alElegir: (fila) => {
                seleccion.informe = fila.id;
                if (tabla) tabla.refrescarFilas();
                cargarEn(zonaDetalle, async () => ({ fila, evaluacion: await N.api("GET", "/api/auditoria/evaluacion", { query: { empresa: fila.empresa, id: fila.evaluacion } }) }), ({ fila: f, evaluacion }) => [
                  N.el("div", { class: "seccion-titulo", text: "Datos del informe" }),
                  N.ficha([
                    ["Empresa", f.empresa],
                    ["Formato", String(f.formato).toUpperCase()],
                    ["Usuario", f.usuario],
                    ["Creado", N.fecha(f.creado)],
                    ["Tamaño", N.texto(f.bytes ? `${N.numero(f.bytes)} B` : "—")],
                  ]),
                  N.el("div", { class: "seccion-titulo", text: "Vista previa de la evaluación" }),
                  ...detalleGenerico(evaluacion.evaluacion),
                ]);
              },
            },
          });
          const filtro = formularioFiltros([selectorEmpresa(lista, empresaElegida)], (valores) => N.ir("reportes", { empresa: valores.empresa }));
          N.pintar(zonaDetalle, [N.vacio({ icono: "reportes", titulo: "Seleccione un informe", texto: "Verá sus datos y una vista previa de la evaluación." })]);
          N.pintar(zona, [
            N.el("div", { class: "barra-herramientas" }, filtro, acciones),
            N.el("div", { class: "rejilla principal" }, N.panel({ titulo: "Historial", sub: `${N.numero(informes.informes.length)} informes`, sinRelleno: true, cuerpo: tabla }), N.panel({ titulo: "Vista previa", cuerpo: zonaDetalle })),
          ]);
        }
      );
    },
  });

  /* ---- Eventos (catálogo) ------------------------------------------------------------------ */

  registrar("eventos", {
    titulo: "Eventos",
    icono: "eventos",
    descripcion: "Catálogo de tipos de evento, con sus claves y su número de apariciones recientes.",
    render(main, ctx) {
      const zona = N.el("div", { class: "columna" });
      N.pintar(main, [cabecera("Catálogo de eventos", "Tipos de evento que registra la plataforma, con las claves que lleva cada uno y cuántas veces aparecen en el análisis reciente.", botonRefrescar(ctx)), zona]);
      cargarEn(zona, () => N.api("GET", "/api/eventos/catalogo", { query: { empresa: ctx.query.empresa || "" } }), (datos) => {
        const tipos = datos.tipos;
        const seguridad = tipos.filter((t) => t.categoria === "seguridad").length;
        let tabla = null;
        tabla = N.tabla({
          id: "eventos-catalogo",
          columnas: [
            { clave: "tipo", titulo: "Tipo", render: (f) => N.el("span", { class: "mono", text: f.tipo }) },
            { clave: "categoria", titulo: "Categoría", render: (f) => N.badge(f.categoria, f.categoria === "seguridad" ? "aviso" : "info") },
            { clave: "obligatorias", titulo: "Claves obligatorias", texto: (f) => f.obligatorias.join(" "), render: (f) => N.chips(f.obligatorias), envolver: true },
            { clave: "opcionales", titulo: "Opcionales", texto: (f) => f.opcionales.join(" "), render: (f) => N.chips(f.opcionales), envolver: true },
            { clave: "ocurrencias", titulo: "Apariciones", render: (f) => N.numero(f.ocurrencias) },
          ],
          filas: tipos,
          vacio: N.vacio({ icono: "eventos", titulo: "Sin tipos", texto: "El catálogo está vacío." }),
        });
        N.pintar(zona, [
          N.el("div", { class: "rejilla-kpi" },
            N.kpi({ etiqueta: "Tipos definidos", valor: N.numero(tipos.length), icono: "eventos" }),
            N.kpi({ etiqueta: "De seguridad", valor: N.numero(seguridad), tono: "aviso", icono: "seguridad" }),
            N.kpi({ etiqueta: "Operativos", valor: N.numero(tipos.length - seguridad), tono: "info", icono: "configuracion" })),
          N.panel({ titulo: "Catálogo", sub: `Análisis de los ${N.numero(datos.analizados)} eventos más recientes`, sinRelleno: true, cuerpo: tabla }),
        ]);
      });
    },
  });

  /* ---- Seguridad --------------------------------------------------------------------------- */

  registrar("seguridad", {
    titulo: "Seguridad",
    icono: "seguridad",
    descripcion: "Postura de la plataforma: alertas, cuentas deshabilitadas, cuarentenas y módulos con problemas.",
    render(main, ctx) {
      const zona = N.el("div", { class: "columna" });
      N.pintar(main, [cabecera("Seguridad", "Alertas y postura de la plataforma. Cualquier problema visible aquí se puede revisar en su sección.", botonRefrescar(ctx)), zona]);
      cargarEn(zona, () => N.api("GET", "/api/seguridad", { query: { empresa: ctx.query.empresa || "" } }), (d) => {
        const cuentas = d.cuentas;
        const sesiones = d.sesiones;
        const cuarentena = d.plugins_en_cuarentena;
        const modulos = d.modulos_con_problemas;
        const nodos = [];
        if (d.instalacion_pendiente) {
          nodos.push(N.alerta("aviso", "La instalación inicial no está completa. Complétela desde la terminal antes de usar la interfaz."));
        }
        if (d.plataforma) nodos.push(N.alerta("info", d.plataforma));
        nodos.push(
          N.el(
            "div",
            { class: "rejilla-kpi" },
            N.kpi({ etiqueta: "Alertas de gravedad alta", valor: N.numero(d.alertas.length), tono: d.alertas.length ? "peligro" : "ok", icono: "alerta" }),
            N.kpi({ etiqueta: "Cuentas", valor: dato(cuentas, (x) => N.numero(x.total)), detalle: cuentas.disponible ? `${N.numero(cuentas.datos.deshabilitadas.length)} deshabilitadas` : cuentas.motivo || "", icono: "usuarios" }),
            N.kpi({ etiqueta: "Sesiones activas", valor: dato(sesiones, (x) => N.numero(x.activas)), icono: "sesiones" }),
            N.kpi({ etiqueta: "Plugins en cuarentena", valor: dato(cuarentena, (x) => N.numero(x.length)), tono: cuarentena.disponible && cuarentena.datos.length ? "peligro" : "ok", icono: "plugins" }),
            N.kpi({ etiqueta: "Módulos con problemas", valor: dato(modulos, (x) => N.numero(x.length)), tono: modulos.disponible && modulos.datos.length ? "aviso" : "ok", icono: "modulos" })
          )
        );
        const tablaAlertas = N.tabla({
          id: "seguridad-alertas",
          columnas: [
            { clave: "creado", titulo: "Fecha", render: (f) => N.fecha(f.creado) },
            { clave: "tipo", titulo: "Evento", render: (f) => N.el("span", { class: "mono", text: f.tipo }) },
            { clave: "actor", titulo: "Actor" },
            { clave: "empresa", titulo: "Empresa" },
          ],
          filas: d.alertas,
          vacio: N.vacio({ icono: "ok", titulo: "Sin alertas", texto: "No hay eventos de gravedad alta en el análisis reciente." }),
        });
        nodos.push(N.panel({ titulo: "Alertas", sub: "Eventos de gravedad alta", sinRelleno: true, cuerpo: tablaAlertas }));
        nodos.push(
          N.el(
            "div",
            { class: "rejilla" },
            N.panel({
              titulo: "Cuentas deshabilitadas",
              sinRelleno: true,
              cuerpo: cuentas.disponible
                ? N.tabla({
                    id: "seguridad-cuentas",
                    buscar: false,
                    columnas: [
                      { clave: "usuario", titulo: "Usuario" },
                      { clave: "empresa", titulo: "Empresa" },
                      { clave: "estado", titulo: "Estado", render: (f) => N.estadoCuenta(f.estado) },
                    ],
                    filas: cuentas.datos.deshabilitadas,
                    vacio: N.vacio({ icono: "ok", titulo: "Ninguna", texto: "No hay cuentas deshabilitadas." }),
                  })
                : N.seccionNoDisponible(cuentas),
            }),
            N.panel({
              titulo: "Plugins en cuarentena",
              sinRelleno: true,
              cuerpo: cuarentena.disponible
                ? N.tabla({
                    id: "seguridad-cuarentena",
                    buscar: false,
                    columnas: [
                      { clave: "id", titulo: "Plugin", render: (f) => N.el("span", { class: "mono", text: f.id }) },
                      { clave: "version", titulo: "Versión" },
                      { clave: "estado", titulo: "Estado", render: (f) => N.estadoPlugin(f) },
                    ],
                    filas: cuarentena.datos,
                    vacio: N.vacio({ icono: "ok", titulo: "Ninguno", texto: "No hay plugins en cuarentena." }),
                  })
                : N.seccionNoDisponible(cuarentena),
            })
          )
        );
        nodos.push(
          N.panel({
            titulo: "Módulos con problemas",
            sinRelleno: true,
            cuerpo: modulos.disponible
              ? N.tabla({
                  id: "seguridad-modulos",
                  buscar: false,
                  columnas: [
                    { clave: "id", titulo: "Módulo", render: (f) => N.el("span", { class: "mono", text: f.id }) },
                    { clave: "problemas", titulo: "Problemas", texto: (f) => f.problemas.join(" "), render: (f) => N.el("span", { text: f.problemas.join(" · ") }), envolver: true },
                  ],
                  filas: modulos.datos,
                  vacio: N.vacio({ icono: "ok", titulo: "Ninguno", texto: "Ningún módulo tiene problemas." }),
                })
              : N.seccionNoDisponible(modulos),
          })
        );
        return nodos;
      });
    },
  });

  /* ---- Mantenimiento ----------------------------------------------------------------------- */

  registrar("mantenimiento", {
    titulo: "Mantenimiento",
    icono: "mantenimiento",
    descripcion: "Diagnóstico del sistema y limpieza de temporales. La limpieza borra archivos y exige confirmación.",
    render(main, ctx) {
      const zona = N.el("div", { class: "columna" });
      const descargar = N.el("button", {
        class: "btn",
        type: "button",
        text: "Exportar diagnóstico",
        onclick: async () => {
          try {
            await N.descargar("/api/mantenimiento/diagnostico", "diagnostico-natxajo.json");
          } catch (fallo) {
            if (!esSesionCaducada(fallo)) N.aviso("error", "No se pudo exportar", fallo.message);
          }
        },
      });
      N.pintar(main, [cabecera("Mantenimiento", "Diagnóstico de la plataforma y limpieza de archivos temporales antiguos.", N.el("div", { class: "acciones" }, descargar, botonRefrescar(ctx))), zona]);
      cargarEn(zona, () => N.api("GET", "/api/mantenimiento"), (datos) => {
        const comprobaciones = N.tabla({
          id: "mantenimiento-comprobaciones",
          buscar: false,
          columnas: [
            { clave: "nombre", titulo: "Comprobación" },
            { clave: "estado", titulo: "Estado", render: (f) => N.estadoComprobacion(f.estado) },
            { clave: "detalle", titulo: "Detalle", envolver: true },
          ],
          filas: datos.comprobaciones,
        });
        return [
          N.el("div", { class: "rejilla" },
            N.panel({ titulo: "Diagnóstico", sub: `Estado global: ${N.texto(datos.estado)}`, sinRelleno: true, cuerpo: comprobaciones }),
            N.panel({ titulo: "Limpieza de temporales", sub: "Planificar no borra nada", cuerpo: vistaLimpieza(ctx) })),
        ];
      });
    },
  });

  function vistaLimpieza(ctx) {
    const horas = N.el("input", { id: "horas", type: "number", min: "1", max: "720", value: "24", inputmode: "numeric" });
    const resultado = N.el("div", { class: "columna", role: "status" });
    let plan = null;
    const planificar = async () => {
      try {
        plan = await N.api("GET", "/api/mantenimiento/limpieza", { query: { horas: horas.value } });
        const archivos = plan.archivos;
        N.pintar(resultado, [
          archivos.length
            ? N.alerta("aviso", `${N.numero(archivos.length)} archivos temporales cumplen el criterio de más de ${plan.horas} horas.`)
            : N.alerta("ok", "No hay archivos temporales que limpiar con este criterio."),
          archivos.length ? N.el("ul", { class: "lista-simple" }, archivos.slice(0, 50).map((ruta) => N.el("li", null, N.el("span", { class: "mono", text: ruta })))) : null,
        ]);
      } catch (fallo) {
        if (!esSesionCaducada(fallo)) N.pintar(resultado, [N.alerta("peligro", fallo.message)]);
      }
    };
    const aplicar = async () => {
      const horasElegidas = Number(horas.value) || 24;
      await ejecutarSeguro(
        () => N.accionCritica((confirmado) => N.api("POST", "/api/acciones/mantenimiento/limpiar", { cuerpo: { horas: horasElegidas, confirmado } }), {
          titulo: "Limpiar archivos temporales",
          texto: `Se borrarán los archivos temporales de más de ${horasElegidas} horas en las carpetas que gestiona la plataforma.`,
          etiqueta: "Limpiar",
        }),
        { exito: {
            titulo: (r) => (r.fallidos ? "Limpieza incompleta" : "Limpieza aplicada"),
            tipo: (r) => (r.fallidos ? "aviso" : "ok"),
            detalle: (r) => `Eliminados ${r.eliminados} de ${r.planeados}` + (r.fallidos ? `. No se pudieron eliminar ${r.fallidos}: revise sus permisos` : ""),
          }, titulo: "No se pudo limpiar" }
      );
      plan = null;
      N.pintar(resultado, []);
    };
    return N.el(
      "div",
      { class: "columna" },
      N.el("div", { class: "filtros" },
        N.el("div", { class: "campo" }, N.el("label", { for: "horas", text: "Antigüedad mínima (horas)" }), horas),
        N.el("button", { class: "btn", type: "button", text: "Planificar", onclick: planificar }),
        N.el("button", { class: "btn btn-peligro", type: "button", text: "Aplicar limpieza (crítica)", onclick: aplicar })),
      N.el("p", { class: "ayuda muted", text: "Solo se borran archivos temporales antiguos de las carpetas gestionadas. Revise el plan antes de aplicar." }),
      resultado
    );
  }

  /* ---- Pruebas HTTP ------------------------------------------------------------------------ */

  const TONO_RESULTADO = { PASS: "ok", FAIL: "peligro", BLOCKED: "aviso", ERROR: "peligro", SKIPPED: "neutro" };
  const ETIQUETA_TRABAJO = { en_curso: "En curso", completado: "Completada", cancelado: "Cancelada", fallido: "Fallida" };
  const TONO_TRABAJO = { en_curso: "aviso", completado: "ok", cancelado: "aviso", fallido: "peligro" };

  function badgeResultado(valor) {
    return N.badge(N.texto(valor), TONO_RESULTADO[valor] || "neutro");
  }

  function opcion(valor, texto) {
    return N.el("option", { value: String(valor), text: String(texto) });
  }

  registrar("pruebas", {
    titulo: "Pruebas HTTP",
    icono: "pruebas",
    descripcion: "Formularios de autenticación contra objetivos registrados, con cuentas sintéticas. Ejecutar una prueba y registrar un objetivo exigen confirmación y reautenticación.",
    render(main, ctx) {
      const zona = N.el("div", { class: "columna" });
      N.pintar(main, [
        cabecera("Pruebas HTTP", "Envía formularios reales a un objetivo autorizado y evalúa cada respuesta. No prueba contraseñas reales ni adivina nada.", N.el("div", { class: "acciones" }, botonRefrescar(ctx))),
        zona,
        N.panel({ titulo: "Petición HTTP interactiva", sub: "Comprueba el servidor, pide confirmación y envía un único POST", cuerpo: panelPeticionInteractiva(ctx) }),
      ]);
      const ctxZona = { ...ctx, refrescar: () => cargarZona() };
      const cargarZona = () => cargarEn(zona, () => N.api("GET", "/api/pruebas"), (datos) => {
        const ctx = ctxZona;
        const progreso = N.el("div", { class: "columna", role: "status" }, N.el("p", { class: "muted", text: "Aún no hay ninguna ejecución en esta sesión." }));
        // Después de pintar la página: el seguimiento necesita el nodo ya conectado.
        setTimeout(() => recuperarTrabajos(progreso, ctx), 0);
        const historial = N.el("div", { class: "columna" });
        return [
          N.el("div", { class: "rejilla" },
            N.panel({ titulo: "Formularios", sub: "Definidos en la configuración de pruebas", sinRelleno: true, cuerpo: vistaFormularios(ctx, datos) }),
            N.panel({ titulo: "Objetivos autorizados", sub: "Solo se prueban orígenes registrados", cuerpo: vistaObjetivos(ctx, datos) })),
          N.panel({ titulo: "Ejecutar una prueba", sub: "Acción crítica: pide confirmación y reautenticación", cuerpo: vistaEjecutar(ctx, datos, progreso) }),
          N.panel({ titulo: "Progreso y resultados", sub: "Se actualiza mientras la prueba se ejecuta", cuerpo: progreso }),
          N.panel({ titulo: "Historial", sub: "Detalle, informes y verificación", cuerpo: vistaHistorial(ctx, datos, historial) }),
          N.panel({ titulo: "Recuperación", sub: "Cierra las ejecuciones que quedaron en curso tras una caída", cuerpo: vistaRecuperacion(ctx) }),
        ];
      });
      cargarZona();
    },
  });

  /* Petición HTTP interactiva. Ningún POST se envía sin una confirmación explícita en pantalla. */
  const FASES_INTERACTIVA = ["navegador_solicitado", "comprobando", "esperando_confirmacion", "enviando"];
  const ETIQUETAS_FASE = {
    navegador_solicitado: "Navegador solicitado",
    comprobando: "Comprobación del servidor",
    esperando_confirmacion: "Espera de confirmación",
    enviando: "Envío POST",
  };

  function filaCampoInteractivo(nombre = "", valor = "", sensible = false) {
    const campoNombre = N.el("input", { type: "text", name: "campo-nombre", maxlength: "40", placeholder: "nombre", value: nombre, "aria-label": "Nombre del campo" });
    const campoValor = N.el("input", { type: sensible ? "password" : "text", name: "campo-valor", maxlength: "500", placeholder: "dato sintético", value: valor, "aria-label": "Valor del campo", autocomplete: "off" });
    const casilla = N.el("input", { type: "checkbox", name: "campo-sensible" });
    casilla.checked = sensible;
    casilla.onchange = () => { campoValor.type = casilla.checked ? "password" : "text"; };
    const quitar = N.el("button", { class: "btn", type: "button", text: "Quitar fila de la petición", onclick: () => fila.remove() });
    const fila = N.el("div", { class: "filtros campo-fila" },
      campoNombre, campoValor,
      N.el("label", { class: "muted" }, casilla, " sensible (no se muestra)"),
      quitar);
    return fila;
  }

  function panelPeticionInteractiva(ctx) {
    const origen = N.el("input", { id: "interactiva-objetivo", type: "url", placeholder: "http://127.0.0.1:8080", maxlength: "200" });
    const ruta = N.el("input", { id: "interactiva-ruta", type: "text", value: "/registro", maxlength: "200" });
    const tipo = N.el("select", { id: "interactiva-tipo" },
      opcion("application/x-www-form-urlencoded", "Formulario (x-www-form-urlencoded)"),
      opcion("application/json", "JSON"));
    const intentos = N.el("input", { id: "interactiva-intentos", type: "number", min: "1", max: "20", value: "20" });
    const intervalo = N.el("input", { id: "interactiva-intervalo", type: "number", min: "0.5", max: "10", step: "0.5", value: "2" });
    const tiempo = N.el("input", { id: "interactiva-tiempo", type: "number", min: "1", max: "30", step: "1", value: "10" });
    const filas = N.el("div", { class: "columna", id: "interactiva-campos" });
    filas.append(filaCampoInteractivo("usuario", "prueba-a", false), filaCampoInteractivo("clave", "", true));
    const añadir = N.el("button", { class: "btn", type: "button", text: "Añadir campo a la petición", onclick: () => filas.append(filaCampoInteractivo()) });
    const estado = N.el("div", { class: "columna", role: "status", id: "interactiva-estado" },
      N.el("p", { class: "muted", text: "Use únicamente datos sintéticos y un servidor autorizado." }));
    const iniciar = N.el("button", {
      id: "interactiva-iniciar", class: "btn btn-peligro", type: "button", text: "Iniciar petición (crítica)",
      onclick: async () => {
        const campos = [...filas.querySelectorAll(".campo-fila")].map((fila) => ({
          nombre: fila.querySelector("input[name=campo-nombre]").value,
          valor: fila.querySelector("input[name=campo-valor]").value,
          sensible: fila.querySelector("input[name=campo-sensible]").checked,
        }));
        const cuerpo = {
          objetivo: origen.value, ruta: ruta.value, tipo_cuerpo: tipo.value, campos,
          intentos: Number(intentos.value), intervalo_s: Number(intervalo.value), tiempo_s: Number(tiempo.value),
        };
        try {
          const respuesta = await N.accionCritica((confirmado) => N.api("POST", "/api/acciones/pruebas/interactiva/iniciar", { cuerpo: { ...cuerpo, confirmado } }), {
            titulo: "Iniciar petición HTTP interactiva",
            texto: `Se abrirá el navegador en ${origen.value || "el objetivo"} y se comprobará el servidor. El POST solo se envía si confirma en la pantalla siguiente. Los campos sensibles no se muestran.`,
            etiqueta: "Iniciar",
          });
          if (respuesta) {
            // El servidor ya tiene los valores desde el inicio: no se dejan escritos en la pantalla.
            filas.querySelectorAll("input[name=campo-valor]").forEach((entrada) => { entrada.value = ""; });
            seguirPeticionInteractiva(estado, respuesta.trabajo, ctx);
          }
        } catch (fallo) {
          if (!esSesionCaducada(fallo)) N.aviso("error", "No se pudo iniciar la petición", fallo.message);
        }
      } });
    return N.el("div", { class: "columna" },
      N.el("div", { class: "filtros" },
        N.el("div", { class: "campo" }, N.el("label", { for: "interactiva-objetivo", text: "Origen autorizado" }), origen),
        N.el("div", { class: "campo" }, N.el("label", { for: "interactiva-ruta", text: "Endpoint" }), ruta),
        N.el("div", { class: "campo" }, N.el("label", { for: "interactiva-tipo", text: "Tipo de contenido" }), tipo)),
      N.el("p", { class: "ayuda muted", text: "Método: POST. Los campos viajan en el cuerpo, nunca en la URL." }),
      N.el("div", { class: "filtros" },
        N.el("div", { class: "campo" }, N.el("label", { for: "interactiva-intentos", text: "Intentos de comprobación" }), intentos),
        N.el("div", { class: "campo" }, N.el("label", { for: "interactiva-intervalo", text: "Intervalo (s)" }), intervalo),
        N.el("div", { class: "campo" }, N.el("label", { for: "interactiva-tiempo", text: "Tiempo máximo (s)" }), tiempo)),
      N.el("fieldset", { class: "campo" }, N.el("legend", { text: "Campos del formulario" }), filas, añadir),
      N.el("div", { class: "acciones" }, iniciar),
      estado);
  }

  function seguirPeticionInteractiva(destino, trabajo, ctx) {
    const marca = {};
    destino.__seguimiento = marca;
    let reintentos = 0;
    const tick = async () => {
      if (destino.__seguimiento !== marca || !destino.isConnected) return;
      try {
        const estado = await N.api("GET", "/api/pruebas/trabajo", { query: { id: trabajo } });
        if (destino.__seguimiento !== marca) return;
        reintentos = 0;
        N.pintar(destino, pintarPeticionInteractiva(estado, trabajo));
        if (estado.estado === "en_curso") setTimeout(tick, 700);
      } catch (fallo) {
        if (destino.__seguimiento !== marca || esSesionCaducada(fallo)) return;
        if (fallo.status === 429 && reintentos < REINTENTOS_SONDEO) {
          reintentos += 1;
          setTimeout(tick, esperaTrasLimite(fallo));
          return;
        }
        N.pintar(destino, [N.alerta("peligro", `No se pudo consultar la petición. ${fallo.message}`), botonReanudar(() => seguirPeticionInteractiva(destino, trabajo, ctx))]);
      }
    };
    tick();
  }

  function decidirPeticion(trabajo, accion, destino) {
    return async () => {
      try {
        await N.api("POST", "/api/pruebas/trabajo/decidir", { cuerpo: { trabajo, accion } });
      } catch (fallo) {
        if (!esSesionCaducada(fallo)) N.aviso("error", "No se pudo registrar la decisión", fallo.message);
      }
    };
  }

  function pintarPeticionInteractiva(estado, trabajo) {
    const resultado = estado.resultado || {};
    const fase = estado.fase;
    const indice = FASES_INTERACTIVA.indexOf(fase);
    const pasos = [
      N.el("li", { text: "Configuración: hecha" }),
      ...FASES_INTERACTIVA.map((f, i) => {
        let marca = "pendiente";
        if (estado.estado === "completado" || (indice > i)) marca = "hecho";
        else if (indice === i && estado.estado === "en_curso") marca = "en curso";
        return N.el("li", { text: `${ETIQUETAS_FASE[f]}: ${marca}` });
      }),
    ];
    const nodos = [N.el("ol", { class: "pasos" }, pasos)];
    if (estado.estado === "en_curso") {
      nodos.push(N.badge(ETIQUETAS_FASE[fase] || "En curso", "info"));
    }
    if (Array.isArray(resultado.comprobaciones) && resultado.comprobaciones.length) {
      nodos.push(N.el("p", { text: `Disponibilidad: ${resultado.disponible ? "disponible" : "no disponible"}` }));
    }
    const progresoComprobacion = (estado.progreso || []).filter((p) => p && typeof p.codigo !== "undefined");
    if (progresoComprobacion.length) {
      nodos.push(N.el("ul", {}, progresoComprobacion.map((p) =>
        N.el("li", { text: `Intento ${p.intento}: ${p.codigo ? `HTTP ${p.codigo} ${p.descripcion}` : `sin respuesta (${p.error || "error"})`} · ${p.duracion_ms} ms` }))));
    }
    if (estado.puede_decidir) {
      const envio = (estado.progreso || []).find((p) => p && p.metodo === "POST" && p.ruta) || {};
      nodos.push(N.alerta("aviso", "Comprueba el navegador y confirma que deseas enviar la petición al servidor de laboratorio."));
      nodos.push(N.el("p", { text: `Método: ${envio.metodo || "POST"} · Endpoint: ${envio.ruta || "-"} · URL: ${envio.url || "-"}` }));
      nodos.push(N.el("div", { class: "acciones" },
        N.el("button", { class: "btn btn-peligro", type: "button", text: "Confirmar y enviar POST", onclick: decidirPeticion(trabajo, "confirmar") }),
        N.el("button", { class: "btn", type: "button", text: "Cancelar", onclick: decidirPeticion(trabajo, "cancelar") })));
    }
    if (estado.estado === "cancelado" || estado.estado === "completado" || estado.estado === "fallido") {
      nodos.push(N.el("p", { text: `Identificador de auditoría (sesión): ${resultado.sesion || "-"}` }));
    }
    if (estado.estado === "cancelado") {
      nodos.push(N.alerta("aviso", `Petición cancelada sin enviar. Motivo: ${resultado.motivo || "cancelada"}.`));
    }
    if (estado.estado === "fallido") {
      nodos.push(N.alerta("peligro", `La petición no se envió: ${estado.error || "error"}.`));
    }
    if (estado.estado === "completado" && resultado.respuesta) {
      const r = resultado.respuesta;
      const cabeceras = (r.cabeceras || []).map(([nombre, valor]) => `${nombre}: ${valor}`).join("\n") || "(sin cabeceras de seguridad)";
      const cuerpo = N.el("pre", { class: "respuesta-http", text: r.cuerpo || "(sin contenido)" });
      const completo = N.el("pre", { class: "respuesta-http", hidden: "" });
      const ver = N.el("button", { class: "btn", type: "button", text: "Ver contenido completo", onclick: async () => {
        const detalle = await N.api("GET", "/api/pruebas/trabajo", { query: { id: trabajo, completo: "1" } });
        completo.textContent = detalle.cuerpo_completo || "(sin contenido)";
        completo.hidden = false;
        ver.disabled = true;
      } });
      nodos.push(N.el("dl", { class: "ficha" },
        N.el("dt", { text: "Método y endpoint" }), N.el("dd", { text: `POST ${(estado.progreso || []).find((p) => p && p.ruta)?.ruta || "-"}` }),
        N.el("dt", { text: "Código HTTP" }), N.el("dd", { text: `${r.codigo} ${r.descripcion}` }),
        N.el("dt", { text: "Tipo de contenido" }), N.el("dd", { text: r.tipo_contenido || "-" }),
        N.el("dt", { text: "Tiempo de respuesta" }), N.el("dd", { text: `${r.duracion_ms} ms` }),
        N.el("dt", { text: "Ubicación" }), N.el("dd", { text: r.ubicacion || "-" }),
        N.el("dt", { text: "Cabeceras de seguridad" }), N.el("dd", { text: cabeceras })),
        N.el("h4", { text: "Contenido recibido (texto, no ejecutado)" }), cuerpo,
        r.truncado ? N.el("div", { class: "acciones" }, ver) : null,
        completo);
    }
    return nodos;
  }

  function tablaFormularios(datos) {
    return N.tabla({
      id: "pruebas-formularios",
      buscar: false,
      columnas: [
        { clave: "id", titulo: "Formulario" },
        { clave: "tipo", titulo: "Tipo" },
        { clave: "ruta", titulo: "Ruta" },
        { clave: "csrf", titulo: "CSRF", render: (f) => N.texto(f.csrf ? "Sí" : "No") },
        { clave: "mfa", titulo: "MFA", render: (f) => N.texto(f.mfa ? "Sí" : "No") },
      ],
      filas: datos.formularios,
      vacio: "No hay formularios configurados.",
    });
  }

  function pintarDescubrimiento(r) {
    const partes = [];
    if (r.desafios && r.desafios.length) {
      partes.push(N.alerta("peligro", `Verificación humana detectada (${r.desafios.join(", ")}). La página no se automatiza: no se prueban credenciales contra ella.`));
    }
    if (r.error) partes.push(N.alerta("peligro", `No se pudo leer la página: ${r.error}`));
    partes.push(N.el("p", { text: `${r.url} · HTTP ${r.codigo_http} · ${r.duracion_ms} ms · redirección: ${r.ubicacion || "ninguna"}` }));
    const cabeceras = Object.keys(r.cabeceras_de_seguridad || {});
    partes.push(N.el("p", { text: `Cabeceras de seguridad: ${cabeceras.length ? cabeceras.join(", ") : "ninguna"}` }));
    const cookies = (r.cookies || []).map((c) => `${c.nombre} (${c.httponly ? "HttpOnly" : "sin HttpOnly"}, ${c.secure ? "Secure" : "sin Secure"}, ${c.samesite ? "SameSite=" + c.samesite : "sin SameSite"})`);
    partes.push(N.el("p", { text: `Cookies: ${cookies.length ? cookies.join("; ") : "ninguna"}` }));
    partes.push(N.tabla({
      id: "descubrir-formularios",
      buscar: false,
      columnas: [
        { clave: "posicion", titulo: "N.º" },
        { clave: "metodo", titulo: "Método" },
        { clave: "destino", titulo: "Destino", render: (f) => f.destino || "—" },
        { clave: "utilizable", titulo: "Utilizable", render: (f) => (f.utilizable ? "sí" : f.motivo_no_utilizable) },
        { clave: "campos", titulo: "Campos", envolver: true, render: (f) => (f.campos.length
          ? f.campos.map((c) => `${c.nombre} (${c.tipo}${c.oculto ? ", oculto, sin valor mostrado" : ""}${c.sugerido_como ? ", sugerido: " + c.sugerido_como : ""})`).join(", ")
          : "sin campos") },
      ],
      filas: r.formularios || [],
      vacio: "La página no tiene formularios.",
    }));
    partes.push(N.el("p", { text: r.nota }));
    return partes;
  }

  function bloqueDescubrimiento() {
    const url = N.el("input", { id: "descubrir-url", type: "url", placeholder: "http://127.0.0.1:8080/login", maxlength: "600", autocomplete: "off" });
    const resultado = N.el("div", { class: "columna", role: "status" });
    const leer = () => {
      const valor = url.value.trim();
      if (!valor) {
        N.pintar(resultado, [N.alerta("peligro", "Escriba la dirección de la página que quiere leer.")]);
        url.focus();
        return;
      }
      N.accionCritica((confirmado) => N.api("POST", "/api/acciones/pruebas/formulario/descubrir", { cuerpo: { url: valor, confirmado } }), {
        titulo: "Leer los formularios de una página",
        texto: "Se envía una única petición GET a la página, que debe pertenecer a un objetivo registrado. No se envían credenciales ni valores de campos.",
        etiqueta: "Leer página",
      }).then((r) => {
        if (!r) return;
        N.pintar(resultado, pintarDescubrimiento(r));
      }).catch((fallo) => {
        if (!esSesionCaducada(fallo)) N.pintar(resultado, [N.alerta("peligro", fallo.message)]);
      });
    };
    return N.el("div", { class: "columna" },
      N.el("h3", { text: "Descubrir formularios desde una página" }),
      N.el("div", { class: "filtros" },
        N.el("div", { class: "campo" }, N.el("label", { for: "descubrir-url", text: "Página del objetivo" }), url),
        N.el("button", { class: "btn", type: "button", text: "Leer página (crítica)", onclick: leer })),
      resultado);
  }

  function vistaFormularios(ctx, datos) {
    // Sin formularios no hay nada que validar ni editar: se dice en la lista y no se ofrece el botón.
    const sinFormularios = datos.formularios.length === 0;
    const lista = (id) => N.el("select", { id, disabled: sinFormularios }, sinFormularios
      ? [N.el("option", { value: "", text: "Cree un formulario primero" })]
      : datos.formularios.map((f) => opcion(f.id, f.id)));
    const elegido = lista("validar-formulario");
    const resultado = N.el("div", { class: "columna", role: "status" });
    const validar = async () => {
      try {
        const respuesta = await N.api("GET", "/api/pruebas/validacion", { query: { formulario: elegido.value } });
        N.pintar(resultado, [
          N.tabla({
            id: "pruebas-validacion",
            buscar: false,
            columnas: [
              { clave: "control", titulo: "Control" },
              { clave: "estado", titulo: "Estado", render: (c) => badgeResultado(c.estado) },
              { clave: "detalle", titulo: "Detalle", envolver: true },
            ],
            filas: respuesta.controles,
          }),
        ]);
      } catch (fallo) {
        if (!esSesionCaducada(fallo)) N.pintar(resultado, [N.alerta("peligro", fallo.message)]);
      }
    };
    const elegidoEditar = lista("editar-formulario");
    const editor = N.el("div", { class: "filtros" },
      N.el("button", { class: "btn btn-primario", type: "button", text: "Nuevo formulario", onclick: () => N.editorFormulario.abrir({ modo: "crear", alGuardar: ctx.refrescar }) }),
      N.el("div", { class: "campo" }, N.el("label", { for: "editar-formulario", text: "Formulario a editar" }), elegidoEditar),
      N.el("button", { class: "btn", type: "button", text: "Abrir editor", disabled: sinFormularios, onclick: () => N.editorFormulario.abrir({ modo: "editar", id: elegidoEditar.value, alGuardar: ctx.refrescar }) }));
    return N.el("div", { class: "columna" },
      tablaFormularios(datos),
      editor,
      bloqueDescubrimiento(),
      N.el("div", { class: "filtros" },
        N.el("div", { class: "campo" }, N.el("label", { for: "validar-formulario", text: "Validar sin enviar peticiones" }), elegido),
        N.el("button", { class: "btn", type: "button", text: "Validar", disabled: sinFormularios, onclick: validar })),
      resultado);
  }

  function etiquetaAutorizacion(estado) {
    const etiquetas = {
      sin_declaracion: "Sin declaración",
      sin_verificacion: "Declarada; sin verificación técnica",
      vigente: "Declarada y con control técnico verificado",
      caducada: "Declaración caducada",
      revocada: "Revocada",
    };
    return etiquetas[estado] || String(estado);
  }

  function lineasInstrucciones(instrucciones) {
    if (instrucciones.tipo === "TXT") {
      return [`Registro TXT en ${instrucciones.nombre}`, `Valor: ${instrucciones.valor}`];
    }
    return [`Publique este contenido en ${instrucciones.url}`, `Contenido: ${instrucciones.cuerpo}`];
  }

  function vistaObjetivos(ctx, datos) {
    const porOrigen = new Map((datos.autorizaciones || []).map((a) => [a.origen, a]));
    const filas = datos.objetivos.map((o) => {
      const a = porOrigen.get(o.origen) || {};
      const verificacion = a.verificacion || null;
      return {
        ...o,
        estado: a.estado || "sin_declaracion",
        expira_en: a.expira_en || null,
        evidencia_sha256: a.evidencia_sha256 || null,
        metodo_verificacion: verificacion ? verificacion.metodo : "no hay",
        verificada_en: verificacion ? verificacion.verificada_en : null,
      };
    });

    // Alta de un objetivo. La URL completa se separa en el servidor: el origen se registra y la ruta se indica aparte.
    const origen = N.el("input", { id: "objetivo-origen", type: "url", placeholder: "https://app.ejemplo.com/login", maxlength: "600", autocomplete: "off" });
    const autorizacion = N.el("input", { id: "objetivo-autorizacion", type: "text", maxlength: "300", autocomplete: "off", placeholder: "Propietario, contrato o referencia de la autorización" });

    // Declaración: quién autoriza, para qué y hasta cuándo. Es un registro, no una prueba de control del destino.
    const referencia = N.el("input", { id: "objetivo-referencia", type: "text", maxlength: "120", autocomplete: "off", placeholder: "Ticket, contrato o acuerdo" });
    const motivo = N.el("input", { id: "objetivo-motivo", type: "text", maxlength: "300", autocomplete: "off", placeholder: "Para qué se prueba y en qué alcance" });
    const dias = N.el("input", { id: "objetivo-dias", type: "number", min: "1", max: "90", step: "1", autocomplete: "off", placeholder: "30 por defecto" });
    const evidencia = N.el("input", { id: "objetivo-evidencia", type: "text", maxlength: "64", autocomplete: "off", placeholder: "SHA-256 del documento (opcional)" });
    const declaracion = () => ({
      referencia: referencia.value.trim(),
      motivo: motivo.value.trim(),
      dias: dias.value.trim(),
      evidencia: evidencia.value.trim(),
    });

    // Acciones sobre un objetivo ya registrado.
    const objetivo = N.el("select", { id: "objetivo-gestion" }, datos.objetivos.length
      ? datos.objetivos.map((o) => opcion(o.origen, o.origen))
      : [N.el("option", { value: "", text: "Registre un objetivo primero", disabled: true })]);
    const metodo = N.el("select", { id: "objetivo-metodo" },
      opcion("dns_txt", "DNS TXT (no contacta el destino)"),
      opcion("http_token", "HTTP por HTTPS (contacta el destino)"));
    const desafioId = N.el("input", { id: "objetivo-desafio", type: "text", maxlength: "36", autocomplete: "off", placeholder: "Se rellena al crear el desafío" });
    const revocacion = N.el("input", { id: "objetivo-revocacion", type: "text", maxlength: "300", autocomplete: "off", placeholder: "Motivo de la revocación" });
    const instrucciones = N.el("div", { id: "objetivo-instrucciones", class: "ayuda", role: "status" });

    // Ejecuta una acción crítica sobre el objetivo elegido y trata su resultado. Cancelar no hace nada.
    const accion = (ruta, { titulo, texto, etiqueta, casilla = null, datosExtra = () => ({}), alResultado }) =>
      N.accionCritica((confirmado) => N.api("POST", ruta, { cuerpo: { origen: objetivo.value, ...datosExtra(), confirmado } }), { titulo, texto, etiqueta, casilla })
        .then((resultado) => {
          if (resultado) alResultado(resultado);
        })
        .catch((fallo) => {
          if (!esSesionCaducada(fallo)) N.aviso("error", `No se pudo completar: ${titulo.toLowerCase()}`, fallo.message);
        });

    const registrar = () => {
      const valor = origen.value.trim();
      if (!valor || !autorizacion.value.trim()) {
        N.aviso("error", "No se pudo registrar el objetivo", "Escriba la dirección del objetivo y quién autoriza la prueba.");
        (valor ? autorizacion : origen).focus();
        return;
      }
      const cuerpo = { origen: valor, autorizacion: autorizacion.value.trim(), ...declaracion() };
      N.accionCritica((confirmado) => N.api("POST", "/api/acciones/pruebas/objetivo", { cuerpo: { ...cuerpo, confirmado } }), {
        titulo: "Registrar objetivo autorizado",
        texto: "Registre solo un origen sobre el que tenga autorización por escrito del propietario. Una declaración no demuestra que usted controle el destino ni que la autorización sea válida. Un destino público solo se prueba después de completar su verificación técnica. Se fija la dirección resuelta: un cambio posterior de DNS detiene las pruebas.",
        etiqueta: "Registrar",
      }).then((resultado) => {
        if (!resultado) return;
        N.aviso("ok", "Objetivo registrado", resultado.origen || valor);
        if (resultado.ruta && resultado.ruta !== "/") N.aviso("ok", "Ruta indicada aparte", `${resultado.ruta} es el endpoint del procedimiento, no parte del objetivo`);
        ctx.refrescar();
      }).catch((fallo) => {
        if (!esSesionCaducada(fallo)) N.aviso("error", "No se pudo registrar el objetivo", fallo.message);
      });
    };

    const declarar = () => accion("/api/acciones/pruebas/objetivo/declarar", {
      titulo: "Declarar autorización",
      texto: "Registra quién autoriza, para qué y hasta cuándo. Es una declaración: no sustituye la verificación técnica, y cada declaración nueva necesita su propio desafío.",
      etiqueta: "Declarar",
      datosExtra: declaracion,
      alResultado: (resultado) => {
        N.aviso("ok", "Autorización declarada", `${resultado.origen}: falta su verificación técnica`);
        ctx.refrescar();
      },
    });

    const iniciarVerificacion = () => accion("/api/acciones/pruebas/objetivo/verificacion/iniciar", {
      titulo: "Crear desafío de verificación",
      texto: "Crea un desafío y un token que solo se muestran ahora. No se contacta el destino en este paso.",
      etiqueta: "Crear desafío",
      datosExtra: () => ({ metodo: metodo.value }),
      alResultado: (resultado) => {
        desafioId.value = resultado.desafio_id;
        N.pintar(instrucciones, [
          N.el("strong", { text: "El token solo se muestra ahora. Publíquelo en el objetivo antes de completar la verificación." }),
          ...lineasInstrucciones(resultado.instrucciones).map((linea) => N.el("div", { text: linea })),
          N.el("span", { text: `Desafío ${resultado.desafio_id}, válido hasta ${N.fecha(resultado.expira_en)}. No se ha contactado el objetivo.` }),
        ]);
        N.aviso("ok", "Desafío creado", "Publique el valor indicado y después complete la verificación.");
      },
    });

    const completarVerificacion = () => {
      const http = metodo.value === "http_token";
      accion("/api/acciones/pruebas/objetivo/verificacion/completar", {
        titulo: "Completar verificación técnica",
        texto: http
          ? "Se contactará la ruta de verificación por HTTPS en la dirección que el nombre resuelva ahora. Confirme que tiene autorización para contactar este destino. Use el mismo método con el que creó el desafío."
          : "Se consultará el registro TXT publicado. No se contacta el destino. Use el mismo método con el que creó el desafío.",
        etiqueta: "Verificar",
        casilla: http ? "Confirmo que tengo autorización para contactar este destino por HTTPS" : null,
        datosExtra: () => ({ desafio: desafioId.value.trim(), contacto_confirmado: http }),
        alResultado: (resultado) => {
          N.aviso(
            "ok",
            "Control técnico verificado",
            `${resultado.origen}: ${resultado.direcciones.join(", ")}. Esto prueba el control del destino, no el permiso para auditarlo: la declaración de autorización sigue siendo necesaria.`,
          );
          ctx.refrescar();
        },
      });
    };

    const revocar = () => accion("/api/acciones/pruebas/objetivo/revocar", {
      titulo: "Revocar autorización",
      texto: `Las peticiones siguientes a ${objetivo.value} se detienen. Una declaración nueva necesita verificación técnica.`,
      etiqueta: "Revocar",
      datosExtra: () => ({ motivo: revocacion.value.trim() }),
      alResultado: () => {
        N.aviso("ok", "Autorización revocada", objetivo.value);
        ctx.refrescar();
      },
    });

    return N.el("div", { class: "columna" },
      N.tabla({
        id: "pruebas-objetivos",
        buscar: false,
        columnas: [
          { clave: "origen", titulo: "Origen", envolver: true },
          { clave: "estado", titulo: "Autorización", render: (f) => etiquetaAutorizacion(f.estado) + (f.expira_en ? ` · vence ${N.fecha(f.expira_en)}` : "") },
          { clave: "evidencia_sha256", titulo: "Evidencia (SHA-256)", envolver: true, render: (f) => f.evidencia_sha256 || "no registrada" },
          { clave: "metodo_verificacion", titulo: "Verificación técnica", render: (f) => (f.verificada_en ? `${f.metodo_verificacion} · ${N.fecha(f.verificada_en)}` : f.metodo_verificacion) },
          { clave: "registrado_en", titulo: "Registrado", render: (f) => N.fecha(f.registrado_en) },
          { clave: "registrado_por", titulo: "Por" },
        ],
        filas,
        vacio: "Aún no hay objetivos registrados.",
      }),
      N.el("p", { class: "ayuda", text: "Una declaración registra quién autoriza, para qué y hasta cuándo. La verificación técnica demuestra el control del nombre o de la dirección. Ninguna sustituye a la otra: un destino público se prueba solo con ambas." }),
      N.el("div", { class: "filtros" },
        N.el("div", { class: "campo" }, N.el("label", { for: "objetivo-origen", text: "URL del objetivo" }), origen, N.el("span", { class: "ayuda", text: "Puede pegar una URL completa: se registra el origen (esquema, host y puerto) y la ruta se indica aparte, como endpoint." })),
        N.el("div", { class: "campo" }, N.el("label", { for: "objetivo-autorizacion", text: "Autorización del propietario" }), autorizacion),
        N.el("button", { class: "btn btn-peligro", type: "button", text: "Registrar (crítica)", onclick: registrar })),
      N.el("div", { class: "filtros" },
        N.el("div", { class: "campo" }, N.el("label", { for: "objetivo-referencia", text: "Referencia de la autorización" }), referencia),
        N.el("div", { class: "campo" }, N.el("label", { for: "objetivo-motivo", text: "Motivo" }), motivo),
        N.el("div", { class: "campo" }, N.el("label", { for: "objetivo-dias", text: "Días de validez" }), dias, N.el("span", { class: "ayuda", text: "Entre 1 y 90. Vacío usa la configuración del sistema." })),
        N.el("div", { class: "campo" }, N.el("label", { for: "objetivo-evidencia", text: "SHA-256 de la evidencia" }), evidencia, N.el("span", { class: "ayuda", text: "Opcional: huella del documento de autorización." }))),
      N.el("div", { class: "filtros" },
        N.el("div", { class: "campo" }, N.el("label", { for: "objetivo-gestion", text: "Objetivo a declarar, verificar o revocar" }), objetivo),
        N.el("button", { class: "btn btn-peligro", type: "button", text: "Declarar autorización (crítica)", onclick: declarar })),
      N.el("div", { class: "filtros" },
        N.el("div", { class: "campo" }, N.el("label", { for: "objetivo-metodo", text: "Método de verificación" }), metodo, N.el("span", { class: "ayuda", text: "DNS TXT no contacta el destino. HTTP contacta su ruta por HTTPS y exige confirmación expresa." })),
        N.el("button", { class: "btn", type: "button", text: "Crear desafío", onclick: iniciarVerificacion })),
      instrucciones,
      N.el("div", { class: "filtros" },
        N.el("div", { class: "campo" }, N.el("label", { for: "objetivo-desafio", text: "Identificador del desafío" }), desafioId),
        N.el("button", { class: "btn", type: "button", text: "Completar verificación (crítica)", onclick: completarVerificacion })),
      N.el("div", { class: "filtros" },
        N.el("div", { class: "campo" }, N.el("label", { for: "objetivo-revocacion", text: "Motivo de la revocación" }), revocacion),
        N.el("button", { class: "btn btn-peligro", type: "button", text: "Revocar autorización (crítica)", onclick: revocar })));
  }

  function vistaEjecutar(ctx, datos, progreso) {
    const catalogo = datos.catalogo || {};
    const suites = Object.keys(catalogo.suites || {});
    const procedimientos = Object.keys(catalogo.procedimientos || {});
    const tipo = N.el("select", { id: "prueba-tipo" }, opcion("suite", "Suite de formularios o credenciales"), opcion("procedimiento", "Procedimiento de seguridad"));
    const nombre = N.el("select", { id: "prueba-nombre" });
    const formulario = N.el("select", { id: "prueba-formulario" }, datos.formularios.map((f) => opcion(f.id, f.id)));
    const objetivo = N.el("select", { id: "prueba-objetivo" }, datos.objetivos.length
      ? datos.objetivos.map((o) => opcion(o.origen, o.origen))
      : [N.el("option", { value: "", text: "Registre un objetivo primero", disabled: true })]);
    const cuentas = N.el("div", { class: "casillas", role: "group", "aria-label": "Cuentas sintéticas" },
      datos.cuentas.map((c) => N.el("label", { class: "casilla" },
        N.el("input", { type: "checkbox", name: "cuenta", value: c.id, checked: c.contrasena_en_entorno }),
        ` ${c.id} (${c.usuario})${c.contrasena_en_entorno ? "" : " · variable no definida"}`)));
    const rellenarNombres = () => {
      const lista = tipo.value === "procedimiento" ? procedimientos : suites;
      N.pintar(nombre, lista.map((n) => opcion(n, n)));
    };
    tipo.addEventListener("change", rellenarNombres);
    rellenarNombres();
    const ejecutar = async () => {
      const cuerpo = {
        tipo: tipo.value,
        nombre: nombre.value,
        formulario: formulario.value,
        objetivo: objetivo.value,
        cuentas: [...cuentas.querySelectorAll("input[name=cuenta]:checked")].map((c) => c.value),
      };
      try {
        const respuesta = await N.accionCritica((confirmado) => N.api("POST", "/api/acciones/pruebas/ejecutar", { cuerpo: { ...cuerpo, confirmado } }), {
          titulo: "Ejecutar prueba HTTP",
          texto: `Se enviarán solicitudes de prueba a ${cuerpo.objetivo || "el objetivo elegido"} con las cuentas sintéticas indicadas. Puede cancelarla desde el panel de progreso.`,
          etiqueta: "Ejecutar",
        });
        if (respuesta) seguir(progreso, respuesta.trabajo, ctx);
      } catch (fallo) {
        if (!esSesionCaducada(fallo)) N.aviso("error", "No se pudo iniciar la prueba", fallo.message);
      }
    };
    return N.el("div", { class: "columna" },
      N.el("div", { class: "filtros" },
        N.el("div", { class: "campo" }, N.el("label", { for: "prueba-tipo", text: "Tipo" }), tipo),
        N.el("div", { class: "campo" }, N.el("label", { for: "prueba-nombre", text: "Suite o procedimiento" }), nombre),
        N.el("div", { class: "campo" }, N.el("label", { for: "prueba-formulario", text: "Formulario" }), formulario),
        N.el("div", { class: "campo" }, N.el("label", { for: "prueba-objetivo", text: "Objetivo" }), objetivo)),
      N.el("fieldset", { class: "campo" }, N.el("legend", { text: "Cuentas sintéticas" }), cuentas),
      N.el("p", { class: "ayuda muted", text: "Los procedimientos usan una sola cuenta. Las contraseñas se leen de variables de entorno: nunca se muestran." }),
      N.el("div", { class: "acciones" }, N.el("button", { class: "btn btn-peligro", type: "button", text: "Ejecutar (crítica)", onclick: ejecutar })));
  }

  /* Sigue una ejecución en segundo plano hasta que termina. Una ventana nueva descarta la anterior. */
  function seguir(progreso, trabajo, ctx) {
    const marca = {};
    progreso.__seguimiento = marca;
    let reintentos = 0;
    const tick = async () => {
      if (progreso.__seguimiento !== marca || !progreso.isConnected) return;
      try {
        const estado = await N.api("GET", "/api/pruebas/trabajo", { query: { id: trabajo } });
        const ejecucion = estado.run_id ? await N.api("GET", "/api/pruebas/ejecucion", { query: { run: estado.run_id } }) : null;
        if (progreso.__seguimiento !== marca) return;
        reintentos = 0;
        N.pintar(progreso, vistaProgreso(estado, ejecucion, trabajo, ctx));
        if (estado.estado === "en_curso") setTimeout(tick, 1000);
      } catch (fallo) {
        if (progreso.__seguimiento !== marca || esSesionCaducada(fallo)) return;
        if (fallo.status === 429 && reintentos < REINTENTOS_SONDEO) {
          reintentos += 1;
          setTimeout(tick, esperaTrasLimite(fallo));
          return;
        }
        N.pintar(progreso, [N.alerta("peligro", `No se pudo consultar la ejecución. ${fallo.message}`), botonReanudar(() => seguir(progreso, trabajo, ctx))]);
      }
    };
    tick();
  }

  /* Tras volver a entrar, la vista retoma la ejecución en curso más reciente de la cuenta. Los
     trabajos siguen en el servidor aunque la sesión caducara: se listan por cuenta, no por una
     ficha guardada en el navegador. Llamar solo cuando `progreso` ya está en la página. */
  async function recuperarTrabajos(progreso, ctx) {
    let activos;
    try {
      activos = (await N.api("GET", "/api/pruebas/trabajos/activos")).trabajos || [];
    } catch (fallo) {
      if (!esSesionCaducada(fallo) && !progreso.__seguimiento) N.pintar(progreso, [N.alerta("peligro", `No se pudieron consultar las ejecuciones en curso. ${fallo.message}`)]);
      return;
    }
    if (activos.length === 0 || progreso.__seguimiento) return;
    const reciente = activos[activos.length - 1];
    N.pintar(progreso, [
      N.alerta("info", activos.length === 1 ? "Hay una ejecución en curso en su cuenta." : `Hay ${activos.length} ejecuciones en curso en su cuenta. Se muestra la más reciente.`),
    ]);
    if (reciente.tipo === "interactiva") seguirPeticionInteractiva(progreso, reciente.id, ctx);
    else seguir(progreso, reciente.id, ctx);
  }

  function vistaProgreso(estado, ejecucion, trabajo, ctx) {
    const resultados = (ejecucion && ejecucion.resultados) || [];
    const recuento = ["PASS", "FAIL", "BLOCKED", "ERROR", "SKIPPED"].map((clave) => {
      const n = resultados.filter((r) => r.resultado === clave).length;
      return N.el("span", { class: "chip" }, N.el("strong", { text: String(n) }), ` ${clave}`);
    });
    const cancelar = N.el("button", {
      class: "btn", type: "button", text: "Cancelar", disabled: estado.estado !== "en_curso",
      onclick: async () => {
        try {
          await N.api("POST", "/api/pruebas/trabajo/cancelar", { cuerpo: { id: trabajo } });
          N.aviso("ok", "Cancelación solicitada", "Los resultados ya evaluados se conservan.");
        } catch (fallo) {
          if (!esSesionCaducada(fallo)) N.aviso("error", "No se pudo cancelar", fallo.message);
        }
      },
    });
    const cabeceraEstado = N.el("div", { class: "filtros" },
      N.badge(ETIQUETA_TRABAJO[estado.estado] || estado.estado, TONO_TRABAJO[estado.estado] || "neutro"),
      ejecucion ? N.el("span", { class: "muted", text: `Ejecución ${ejecucion.id} · ${N.numero(resultados.length)} resultados · ${N.numero(ejecucion.solicitudes)} solicitudes` }) : N.el("span", { class: "muted", text: "Iniciando la ejecución…" }),
      cancelar);
    return [
      cabeceraEstado,
      estado.error ? N.alerta("peligro", estado.error) : null,
      N.el("div", { class: "chips" }, recuento),
      resultados.length
        ? N.tabla({
          id: "pruebas-resultados",
          columnas: [
            { clave: "posicion", titulo: "#" },
            { clave: "caso", titulo: "Caso", envolver: true },
            { clave: "cuenta", titulo: "Cuenta" },
            { clave: "resultado", titulo: "Resultado", render: (r) => badgeResultado(r.resultado) },
            { clave: "observado", titulo: "Observado" },
            { clave: "codigo_http", titulo: "HTTP", render: (r) => N.texto(r.codigo_http) },
            { clave: "duracion_ms", titulo: "ms", render: (r) => N.texto(r.duracion_ms) },
            { clave: "motivo", titulo: "Motivo", envolver: true },
          ],
          filas: resultados,
        })
        : null,
    ];
  }

  function vistaHistorial(ctx, datos, zona) {
    let elegida = null;
    const formato = N.el("select", { id: "informe-formato" }, ["json", "csv", "html", "txt"].map((f) => opcion(f, f.toUpperCase())));
    const salida = N.el("div", { class: "columna", role: "status" });
    const detalle = async (run) => {
      elegida = run;
      try {
        const ejecucion = await N.api("GET", "/api/pruebas/ejecucion", { query: { run } });
        N.pintar(salida, [
          N.el("p", { class: "muted", text: `Ejecución ${ejecucion.id} · ${ejecucion.estado} · ${N.numero(ejecucion.resultados.length)} resultados` }),
          N.tabla({
            id: "pruebas-detalle",
            columnas: [
              { clave: "caso", titulo: "Caso", envolver: true },
              { clave: "cuenta", titulo: "Cuenta" },
              { clave: "resultado", titulo: "Resultado", render: (r) => badgeResultado(r.resultado) },
              { clave: "codigo_http", titulo: "HTTP", render: (r) => N.texto(r.codigo_http) },
              { clave: "motivo", titulo: "Motivo / error", envolver: true },
            ],
            filas: ejecucion.resultados,
          }),
        ]);
      } catch (fallo) {
        if (!esSesionCaducada(fallo)) N.pintar(salida, [N.alerta("peligro", fallo.message)]);
      }
    };
    const exportar = async () => {
      if (!elegida) return N.aviso("aviso", "Elija una ejecución", "Pulse «Ver» en el historial antes de exportar.");
      try {
        const respuesta = await N.api("POST", "/api/acciones/pruebas/exportar", { cuerpo: { run: elegida, formato: formato.value } });
        N.aviso("ok", "Informe exportado", `${respuesta.informe.ruta} · SHA-256 ${respuesta.informe.sha256.slice(0, 16)}…`);
      } catch (fallo) {
        if (!esSesionCaducada(fallo)) N.aviso("error", "No se pudo exportar", fallo.message);
      }
    };
    const verificar = async () => {
      try {
        const respuesta = await N.api("POST", "/api/acciones/pruebas/verificar");
        N.pintar(salida, [
          N.tabla({
            id: "pruebas-verificacion",
            buscar: false,
            columnas: [
              { clave: "estado", titulo: "Estado", render: (d) => N.estadoComprobacion(d.estado) },
              { clave: "formato", titulo: "Formato" },
              { clave: "run_id", titulo: "Ejecución", envolver: true },
              { clave: "creado_en", titulo: "Creado", render: (d) => N.fecha(d.creado_en) },
            ],
            filas: respuesta.verificacion,
            vacio: "No hay informes exportados.",
          }),
        ]);
      } catch (fallo) {
        if (!esSesionCaducada(fallo)) N.aviso("error", "No se pudo verificar", fallo.message);
      }
    };
    N.pintar(zona, [
      N.tabla({
        id: "pruebas-historial",
        columnas: [
          { clave: "iniciado_en", titulo: "Inicio", render: (e) => N.fecha(e.iniciado_en) },
          { clave: "suite", titulo: "Suite" },
          { clave: "origen", titulo: "Objetivo", envolver: true },
          { clave: "estado", titulo: "Estado" },
          { clave: "solicitudes", titulo: "Solicitudes", render: (e) => N.texto(e.solicitudes) },
          { clave: "ver", titulo: "", render: (e) => N.el("button", { class: "btn", type: "button", text: "Ver", onclick: () => detalle(e.id) }) },
        ],
        filas: datos.historial,
        vacio: "Todavía no hay ejecuciones registradas.",
      }),
      N.el("div", { class: "filtros" },
        N.el("div", { class: "campo" }, N.el("label", { for: "informe-formato", text: "Formato del informe" }), formato),
        N.el("button", { class: "btn", type: "button", text: "Exportar la ejecución elegida", onclick: exportar }),
        N.el("button", { class: "btn", type: "button", text: "Verificar informes", onclick: verificar })),
      salida,
    ]);
    return undefined;
  }

  function vistaRecuperacion(ctx) {
    const recuperar = async () => {
      try {
        const respuesta = await N.accionCritica((confirmado) => N.api("POST", "/api/acciones/pruebas/recuperar", { cuerpo: { confirmado } }), {
          titulo: "Recuperar ejecuciones interrumpidas",
          texto: "Las ejecuciones en curso que no pertenecen a esta sesión se cierran como canceladas. Sus resultados se conservan.",
          etiqueta: "Recuperar",
        });
        if (!respuesta) return;
        N.aviso("ok", "Recuperación completada", `Ejecuciones recuperadas: ${respuesta.recuperadas.length}`);
        ctx.refrescar();
      } catch (fallo) {
        if (!esSesionCaducada(fallo)) N.aviso("error", "No se pudo recuperar", fallo.message);
      }
    };
    return N.el("div", { class: "columna" },
      N.el("p", { class: "muted", text: "No borra nada. Use esta acción solo si no hay otra instancia de la plataforma ejecutando pruebas." }),
      N.el("div", { class: "acciones" }, N.el("button", { class: "btn btn-peligro", type: "button", text: "Recuperar (crítica)", onclick: recuperar })));
  }

  /* ---- Configuración ----------------------------------------------------------------------- */

  const ETIQUETAS_TEMA = { oscuro: "Oscuro (corporativo)", claro: "Claro" };
  const ETIQUETAS_DENSIDAD = { comoda: "Cómoda", compacta: "Compacta" };
  const ETIQUETAS_MOVIMIENTO = { normal: "Normal", reducido: "Reducido" };
  const ETIQUETAS_ACTUALIZACION = { 0: "Manual", 30: "Cada 30 segundos", 60: "Cada minuto", 300: "Cada 5 minutos" };

  function opcionesTexto(valores, etiquetas) {
    return valores.map((valor) => ({ valor: String(valor), texto: etiquetas[valor] || String(valor) }));
  }

  registrar("configuracion", {
    titulo: "Configuración",
    icono: "configuracion",
    descripcion: "Preferencias visuales de esta interfaz e información del sistema.",
    render(main, ctx) {
      const zona = N.el("div", { class: "columna" });
      N.pintar(main, [cabecera("Configuración", "Preferencias visuales de esta interfaz e información del sistema.", botonRefrescar(ctx)), zona]);
      cargarEn(zona, () => N.api("GET", "/api/configuracion"), (datos) => {
        const p = datos.preferencias;
        const o = datos.opciones;
        const error = N.el("div", { class: "alerta peligro", role: "alert", hidden: true });
        const campos = {
          tema: N.campo({ id: "tema", etiqueta: "Tema", opciones: opcionesTexto(o.temas, ETIQUETAS_TEMA), valor: p.tema }),
          densidad: N.campo({ id: "densidad", etiqueta: "Densidad", opciones: opcionesTexto(o.densidades, ETIQUETAS_DENSIDAD), valor: p.densidad }),
          movimiento: N.campo({ id: "movimiento", etiqueta: "Animaciones", opciones: opcionesTexto(o.movimientos, ETIQUETAS_MOVIMIENTO), valor: p.movimiento }),
          pagina_inicio: N.campo({
            id: "pagina_inicio",
            etiqueta: "Página de inicio",
            opciones: o.paginas.map((id) => ({ valor: id, texto: N.paginas[id] ? N.paginas[id].titulo : id })),
            valor: p.pagina_inicio,
          }),
          actualizacion_segundos: N.campo({ id: "actualizacion_segundos", etiqueta: "Actualización automática", opciones: opcionesTexto(o.actualizaciones, ETIQUETAS_ACTUALIZACION), valor: String(p.actualizacion_segundos) }),
          filas_por_pagina: N.campo({ id: "filas_por_pagina", etiqueta: "Filas por página", opciones: opcionesTexto(o.filas, {}), valor: String(p.filas_por_pagina) }),
        };
        const notificaciones = N.el("input", { id: "notificaciones", type: "checkbox", checked: p.notificaciones ? true : null });
        const formulario = N.el(
          "form",
          {
            class: "columna",
            onsubmit: async (evento) => {
              evento.preventDefault();
              error.hidden = true;
              const cuerpo = {
                tema: campos.tema.querySelector("select").value,
                densidad: campos.densidad.querySelector("select").value,
                movimiento: campos.movimiento.querySelector("select").value,
                pagina_inicio: campos.pagina_inicio.querySelector("select").value,
                actualizacion_segundos: Number(campos.actualizacion_segundos.querySelector("select").value),
                filas_por_pagina: Number(campos.filas_por_pagina.querySelector("select").value),
                notificaciones: notificaciones.checked,
              };
              try {
                const guardadas = await N.api("POST", "/api/preferencias", { cuerpo });
                N.aplicarPreferencias(guardadas.preferencias);
                N.aviso("ok", "Preferencias guardadas");
              } catch (fallo) {
                if (esSesionCaducada(fallo)) return;
                error.textContent = fallo.message;
                error.hidden = false;
              }
            },
          },
          error,
          N.el("div", { class: "rejilla" }, Object.values(campos)),
          N.el("label", { class: "casilla", for: "notificaciones" }, notificaciones, N.el("span", { text: "Mostrar avisos informativos (los errores siempre se muestran)" })),
          N.el("div", { class: "acciones" }, N.el("button", { class: "btn btn-primario", type: "submit", text: "Guardar preferencias" }))
        );
        const sistema = datos.restringido
          ? N.ficha([["Versión", datos.version]])
          : N.ficha([
              ["Versión", datos.version],
              ["Estado del núcleo", datos.estado_nucleo],
              ["Servicios", N.numero(datos.servicios)],
              ["Python", datos.python],
              ["SQLite", datos.sqlite],
              ["Sistema", datos.sistema],
            ]);
        const sesion = N.estado.sesion || {};
        return [
          datos.aviso_preferencias ? N.alerta("aviso", datos.aviso_preferencias) : null,
          datos.restringido ? N.alerta("aviso", "El detalle técnico del sistema solo lo ve la plataforma.") : null,
          N.el("div", { class: "rejilla principal" },
            N.panel({ titulo: "Preferencias de la interfaz", sub: "Se guardan en config/interfaz.json", cuerpo: formulario }),
            N.el("div", { class: "columna" },
              N.panel({ titulo: "Sistema", cuerpo: sistema }),
              N.panel({ titulo: "Sesión", cuerpo: N.ficha([["Usuario", sesion.usuario], ["Empresa", sesion.empresa]]) }))),
        ];
      });
    },
  });

  /* Funciones que usan otras partes de la aplicación. */
  N.pedirTexto = pedirTexto;
  N.detalleGenerico = detalleGenerico;
})();
