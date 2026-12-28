/* NATXAJO · aplicación: arranque, acceso, cierre de sesión, navegación lateral, enrutado de páginas,
   preferencias visuales y actualización automática. Toda la información llega de la API local. */
(() => {
  "use strict";

  const N = window.NATXAJO;
  const raiz = document.getElementById("app");
  const PAGINA_POR_DEFECTO = "panel";

  // Identidad de la pre-release (0.2.0-pre.1). El servidor la envía en `pre_release` y solo se muestra
  // cuando está activa: nunca se presenta como versión estable.
  function avisoPrerelease(identidad) {
    if (!identidad || !identidad.activa) return null;
    return N.alerta("aviso", `${identidad.identificacion} · ${identidad.estado}. ${identidad.aviso}`);
  }
  function etiquetaPrerelease(identidad) {
    return identidad && identidad.activa ? " · PRE-RELEASE" : "";
  }
  const ETIQUETAS_ACTUALIZACION = {
    0: "manual",
    30: "cada 30 segundos",
    60: "cada minuto",
    300: "cada 5 minutos",
  };

  /* Referencias del shell autenticado. Es null mientras se muestra la pantalla de acceso. */
  let shell = null;

  /* ---- Estado de sesión --------------------------------------------------------------------- */

  function sesionIniciada() {
    return Boolean(N.estado.sesion && N.estado.sesion.autenticado);
  }

  function accesoA(id) {
    const paginas = (N.estado.sesion && N.estado.sesion.paginas) || {};
    return paginas[id] || "sin_permiso";
  }

  function paginaInicio() {
    const prefs = N.estado.preferencias;
    return (prefs && prefs.pagina_inicio) || PAGINA_POR_DEFECTO;
  }

  /* Borra datos que pertenecen a una sesión concreta para que no pasen a la siguiente. */
  function reiniciarEstadoDeSesion() {
    N.estado.empresas = null;
    N.estado.seleccion = null;
    N.estado.tablas = new Map();
    N.estado.pagina = null;
    if (N.estado.cerrarModal) N.estado.cerrarModal();
  }

  /* ---- Preferencias visuales y actualización automática ------------------------------------- */

  N.aplicarPreferencias = function aplicarPreferencias(prefs) {
    const html = document.documentElement;
    html.dataset.tema = prefs.tema;
    html.dataset.densidad = prefs.densidad;
    html.dataset.movimiento = prefs.movimiento;
    N.estado.preferencias = prefs;
    programarActualizacion();
  };

  function detenerActualizacion() {
    if (N.estado.temporizador) clearInterval(N.estado.temporizador);
    N.estado.temporizador = null;
  }

  /* Cada refresco automático vuelve a leer la página actual a través de la API, y cada lectura
     queda auditada. Por eso el valor por defecto es manual. */
  function programarActualizacion() {
    detenerActualizacion();
    const segundos = (N.estado.preferencias && N.estado.preferencias.actualizacion_segundos) || 0;
    if (shell) {
      shell.indicador.textContent = `Actualización ${ETIQUETAS_ACTUALIZACION[segundos] || "manual"}`;
    }
    if (segundos > 0 && sesionIniciada()) {
      N.estado.temporizador = setInterval(() => {
        if (N.estado.modalAbierto || document.hidden) return;
        // Las lecturas de este refresco no renuevan la sesión. El indicador se limpia con la
        // siguiente interacción real, porque algunas lecturas de la página se hacen después.
        N.estado.refrescoAutomatico = true;
        dibujarPagina();
      }, segundos * 1000);
    }
  }

  /* ---- Navegación y páginas ----------------------------------------------------------------- */

  function alternarMenu(abrir) {
    if (!shell) return;
    const abierto = typeof abrir === "boolean" ? abrir : !shell.app.classList.contains("menu-abierto");
    shell.app.classList.toggle("menu-abierto", abierto);
    shell.botonMenu.setAttribute("aria-expanded", String(abierto));
  }

  function cerrarMenu() {
    alternarMenu(false);
  }

  function puertaDeAcceso(definicion, acceso) {
    const motivo =
      acceso === "solo_plataforma"
        ? "Esta sección está reservada a la cuenta de la plataforma. Una cuenta de empresa solo ve sus propios datos."
        : "Su rol no incluye permisos de lectura para esta sección.";
    return N.el(
      "div",
      { class: "columna" },
      N.cabeceraPagina({ titulo: definicion.titulo, descripcion: definicion.descripcion }),
      N.panel({ titulo: "Acceso restringido", cuerpo: N.seccionNoDisponible({ motivo }) })
    );
  }

  /* Pinta la página indicada por la ruta. No reinicia el temporizador. */
  function dibujarPagina() {
    if (!shell || !sesionIniciada()) return;
    const { pagina, query } = N.rutaActual();
    // hasOwn: un hash como #/constructor no debe resolverse a una propiedad heredada.
    const definicion = Object.hasOwn(N.paginas, pagina) ? N.paginas[pagina] : null;
    if (!definicion) {
      N.ir(paginaInicio());
      return;
    }
    N.estado.pagina = definicion.id;
    shell.enlaces.forEach((enlace, id) => {
      if (id === definicion.id) enlace.setAttribute("aria-current", "page");
      else enlace.removeAttribute("aria-current");
    });
    document.title = `${definicion.titulo} · NATXAJO`;
    shell.titulo.textContent = definicion.titulo;
    const acceso = accesoA(definicion.id);
    if (acceso !== "ok") {
      N.pintar(shell.contenido, [puertaDeAcceso(definicion, acceso)]);
      return;
    }
    definicion.render(shell.contenido, { query, refrescar: dibujarPagina });
  }

  /* Cambio de página: pinta, reinicia la cadencia de actualización y sube al inicio. */
  function navegar() {
    if (!shell) return;
    dibujarPagina();
    programarActualizacion();
    window.scrollTo(0, 0);
  }

  function construirNavegacion() {
    return N.listaPaginas().map((definicion) => {
      const ruta = `#/${definicion.id}`;
      const acceso = accesoA(definicion.id);
      return { definicion, ruta, acceso };
    });
  }

  function montarShell() {
    const sesion = N.estado.sesion;
    const enlaces = new Map();
    const nav = N.el(
      "nav",
      { class: "nav", "aria-label": "Secciones" },
      construirNavegacion().map(({ definicion, ruta, acceso }) => {
        const enlace = N.el(
          "a",
          {
            href: ruta,
            title: definicion.descripcion,
            class: acceso === "ok" ? null : "restringida",
            onclick: (evento) => {
              cerrarMenu();
              if (location.hash === ruta) {
                evento.preventDefault();
                navegar();
              }
            },
          },
          N.icono(definicion.icono),
          N.el("span", { class: "etiqueta", text: definicion.titulo }),
          acceso === "ok" ? null : N.icono("candado", "candado")
        );
        enlaces.set(definicion.id, enlace);
        return enlace;
      })
    );
    const sidebar = N.el(
      "aside",
      { class: "sidebar", id: "lateral", "aria-label": "Navegación principal" },
      N.el(
        "div",
        { class: "marca" },
        N.el("div", { class: "marca-logo", "aria-hidden": "true", text: "N" }),
        N.el(
          "div",
          { class: "marca-texto" },
          N.el("strong", { text: "NATXAJO" }),
          N.el("span", { text: "Auditor de autenticación" })
        )
      ),
      nav,
      N.el(
        "div",
        { class: "pie-lateral" },
        N.el(
          "div",
          { class: "usuario" },
          sesion.usuario,
          N.el("small", { text: sesion.plataforma ? "Cuenta de plataforma" : `Empresa ${sesion.empresa}` })
        ),
        N.el(
          "button",
          { class: "btn btn-fantasma btn-pequeno", type: "button", onclick: cambiarContrasena },
          "Cambiar mi contraseña"
        ),
        N.el(
          "button",
          { class: "btn btn-fantasma btn-pequeno", type: "button", onclick: cerrarSesion },
          N.icono("salir"),
          "Cerrar sesión"
        )
      )
    );
    const botonMenu = N.el(
      "button",
      {
        class: "icon-btn menu-btn",
        type: "button",
        "aria-label": "Abrir o cerrar el menú",
        "aria-controls": "lateral",
        "aria-expanded": "false",
        onclick: () => alternarMenu(),
      },
      N.icono("menu")
    );
    const titulo = N.el("h1");
    const indicador = N.el("span", { class: "estado-linea" });
    const contenido = N.el("main", { class: "contenido", id: "contenido", tabindex: "-1" });
    const topbar = N.el(
      "header",
      { class: "topbar" },
      botonMenu,
      N.el("span", { class: "migas", text: `NATXAJO · ${sesion.version || ""}${etiquetaPrerelease(sesion.pre_release)}`.trim() }),
      titulo,
      N.el("span", { class: "espacio" }),
      indicador
    );
    const app = N.el("div", { class: "app" }, sidebar, N.el("div", { class: "area" }, topbar, avisoPrerelease(sesion.pre_release), contenido));
    // El fondo oscurecido del menú móvil pertenece a .app, así que un clic directo ahí lo cierra.
    app.addEventListener("click", (evento) => {
      if (evento.target === app) cerrarMenu();
    });
    shell = { app, enlaces, titulo, indicador, contenido, botonMenu };
    N.pintar(raiz, app);
  }

  /* ---- Acceso ------------------------------------------------------------------------------- */

  function mostrarAcceso(datos) {
    shell = null;
    detenerActualizacion();
    document.title = "Acceso · NATXAJO";
    const pendiente = Boolean(datos.instalacion_pendiente);
    const mensaje = N.el("span");
    const error = N.el("div", { class: "alerta peligro", role: "alert", hidden: true }, N.icono("alerta"), mensaje);
    const campoUsuario = N.campo({
      id: "usuario",
      etiqueta: "Usuario",
      autocomplete: "username",
      maxlength: "40",
      required: true,
    });
    const campoContrasena = N.campo({
      id: "contrasena",
      etiqueta: "Contraseña",
      tipo: "password",
      autocomplete: "current-password",
      required: true,
    });
    const usuarioEl = campoUsuario.querySelector("input");
    const contrasenaEl = campoContrasena.querySelector("input");
    const boton = N.el("button", { class: "btn btn-primario", type: "submit", text: "Entrar" });

    const mostrarError = (texto) => {
      mensaje.textContent = texto;
      error.hidden = false;
    };

    const enviar = async (evento) => {
      evento.preventDefault();
      error.hidden = true;
      const usuario = usuarioEl.value.trim();
      const contrasena = contrasenaEl.value;
      if (!usuario || !contrasena) {
        mostrarError("Escriba su usuario y su contraseña.");
        return;
      }
      boton.disabled = true;
      try {
        const respuesta = await N.api("POST", "/api/sesion/entrar", { cuerpo: { usuario, contrasena } });
        contrasenaEl.value = "";
        iniciarSesion(respuesta);
      } catch (fallo) {
        contrasenaEl.value = "";
        mostrarError(fallo.codigo === "credenciales" ? "Usuario o contraseña incorrectos." : fallo.message);
        contrasenaEl.focus();
      } finally {
        boton.disabled = false;
      }
    };

    const formulario = N.el(
      "form",
      { class: "acceso-form", onsubmit: enviar },
      error,
      campoUsuario,
      campoContrasena,
      boton
    );
    if (pendiente) {
      usuarioEl.disabled = true;
      contrasenaEl.disabled = true;
      boton.disabled = true;
    }
    const tarjeta = N.el(
      "section",
      { class: "acceso-tarjeta", "aria-labelledby": "acceso-titulo" },
      N.el(
        "div",
        { class: "marca" },
        N.el("div", { class: "marca-logo", "aria-hidden": "true", text: "N" }),
        N.el(
          "div",
          { class: "marca-texto" },
          N.el("strong", { text: "NATXAJO" }),
          N.el("span", { text: "Auditor de autenticación" })
        )
      ),
      N.el(
        "div",
        null,
        N.el("h1", { id: "acceso-titulo", text: "Iniciar sesión" }),
        N.el("p", { class: "muted", text: "Acceda con su cuenta para usar el auditor." })
      ),
      pendiente
        ? N.alerta("aviso", "La instalación inicial no está completa. Complétela en la terminal y vuelva a abrir esta interfaz.")
        : null,
      avisoPrerelease(datos.pre_release),
      formulario,
      pendiente
        ? null
        : N.el("button", {
            class: "enlace-acceso",
            type: "button",
            text: "¿Olvidaste tu contraseña?",
            onclick: () => mostrarRecuperacion(datos),
          }),
      N.el("p", { class: "muted mono", text: `Versión ${datos.version || "—"}${etiquetaPrerelease(datos.pre_release)}` })
    );
    N.pintar(raiz, N.el("main", { class: "acceso" }, tarjeta));
    if (!pendiente) usuarioEl.focus();
  }

  /* Recuperación de contraseña sin sesión. El paso 1 pide solo el nombre de cuenta y responde igual exista
     la cuenta o no. El paso 2 pide el código que facilita un administrador y la nueva contraseña. Este
     flujo nunca cambia una contraseña sin ese código. */
  function mostrarRecuperacion(datos) {
    document.title = "Recuperar contraseña · NATXAJO";
    const zonaMensaje = N.el("div", { "aria-live": "polite" });
    const zonaFinal = N.el("div");
    const mostrar = (tono, texto) => N.pintar(zonaMensaje, [N.alerta(tono, texto, tono === "peligro" ? "alerta" : "ok")]);
    const limpiar = () => N.pintar(zonaMensaje, []);
    const pieVolver = N.el(
      "div",
      { class: "acceso-pie" },
      N.el("button", { class: "btn", type: "button", text: "Volver al inicio de sesión", onclick: () => mostrarAcceso(datos) })
    );

    const campoUsuario1 = N.campo({ id: "recuperar-usuario", etiqueta: "Usuario", autocomplete: "username", maxlength: "40", required: true });
    const usuarioEl1 = campoUsuario1.querySelector("input");
    const botonSolicitar = N.el("button", { class: "btn btn-primario", type: "submit", text: "Solicitar recuperación" });
    const paso1 = N.el(
      "form",
      {
        class: "acceso-form",
        onsubmit: async (evento) => {
          evento.preventDefault();
          limpiar();
          const usuario = usuarioEl1.value.trim();
          if (!usuario) {
            mostrar("peligro", "Escriba el nombre de su cuenta.");
            return;
          }
          botonSolicitar.disabled = true;
          try {
            const respuesta = await N.api("POST", "/api/sesion/recuperacion/solicitar", { cuerpo: { usuario } });
            usuarioEl2.value = usuario;
            paso2.hidden = false;
            mostrar("aviso", respuesta.mensaje);
            codigoEl.focus();
          } catch (fallo) {
            mostrar("peligro", fallo.message);
          } finally {
            botonSolicitar.disabled = false;
          }
        },
      },
      campoUsuario1,
      botonSolicitar
    );

    const campoUsuario2 = N.campo({ id: "recuperar-usuario-2", etiqueta: "Usuario", autocomplete: "username", maxlength: "40", required: true });
    const usuarioEl2 = campoUsuario2.querySelector("input");
    const campoCodigo = N.campo({
      id: "recuperar-codigo",
      etiqueta: "Código de recuperación",
      autocomplete: "one-time-code",
      maxlength: "64",
      required: true,
      ayuda: "Lo facilita un administrador de NATXAJO. Es de un solo uso y caduca.",
    });
    const codigoEl = campoCodigo.querySelector("input");
    const campoNueva = N.campo({
      id: "recuperar-nueva",
      etiqueta: "Nueva contraseña",
      tipo: "password",
      autocomplete: "new-password",
      maxlength: "256",
      required: true,
      ayuda: "Mínimo 12 caracteres. Use una contraseña que no haya usado en otra cuenta.",
    });
    const nuevaEl = campoNueva.querySelector("input");
    const campoRepetida = N.campo({ id: "recuperar-repetida", etiqueta: "Repita la nueva contraseña", tipo: "password", autocomplete: "new-password", maxlength: "256", required: true });
    const repetidaEl = campoRepetida.querySelector("input");
    const botonCambiar = N.el("button", { class: "btn btn-primario", type: "submit", text: "Cambiar contraseña" });
    const paso2 = N.el(
      "form",
      {
        class: "acceso-form",
        hidden: true,
        onsubmit: async (evento) => {
          evento.preventDefault();
          limpiar();
          const usuario = usuarioEl2.value.trim();
          const codigo = codigoEl.value.trim();
          const nueva = nuevaEl.value;
          const repetida = repetidaEl.value;
          if (!usuario || !codigo || !nueva) {
            mostrar("peligro", "Complete el usuario, el código y la nueva contraseña.");
            return;
          }
          if (nueva !== repetida) {
            mostrar("peligro", "Las contraseñas nuevas no coinciden.");
            repetidaEl.focus();
            return;
          }
          botonCambiar.disabled = true;
          try {
            const respuesta = await N.api("POST", "/api/sesion/recuperacion/completar", { cuerpo: { usuario, codigo, nueva } });
            codigoEl.value = "";
            nuevaEl.value = "";
            repetidaEl.value = "";
            paso1.hidden = true;
            paso2.hidden = true;
            pieVolver.hidden = true;
            mostrar("ok", respuesta.mensaje);
            N.pintar(zonaFinal, [N.el("button", { class: "btn btn-primario", type: "button", text: "Ir al inicio de sesión", onclick: () => mostrarAcceso(datos) })]);
          } catch (fallo) {
            codigoEl.value = "";
            nuevaEl.value = "";
            repetidaEl.value = "";
            mostrar("peligro", fallo.message);
            codigoEl.focus();
          } finally {
            botonCambiar.disabled = false;
          }
        },
      },
      campoUsuario2,
      campoCodigo,
      campoNueva,
      campoRepetida,
      botonCambiar
    );

    const tarjeta = N.el(
      "section",
      { class: "acceso-tarjeta", "aria-labelledby": "recuperar-titulo" },
      N.el(
        "div",
        { class: "marca" },
        N.el("div", { class: "marca-logo", "aria-hidden": "true", text: "N" }),
        N.el("div", { class: "marca-texto" }, N.el("strong", { text: "NATXAJO" }), N.el("span", { text: "Auditor de autenticación" }))
      ),
      N.el(
        "div",
        null,
        N.el("h1", { id: "recuperar-titulo", text: "Recuperar contraseña" }),
        N.el("p", { class: "muted", text: "Solicite la recuperación. Cuando un administrador le facilite el código, elija una nueva contraseña." }),
        N.el("p", { class: "muted", text: "Si es el único administrador, use su clave de recuperación en la terminal de NATXAJO, en este equipo: deje el usuario vacío al entrar." })
      ),
      zonaMensaje,
      paso1,
      paso2,
      zonaFinal,
      pieVolver
    );
    N.pintar(raiz, N.el("main", { class: "acceso" }, tarjeta));
    usuarioEl1.focus();
  }

  function iniciarSesion(datos) {
    N.estado.sesion = datos;
    reiniciarEstadoDeSesion();
    N.aplicarPreferencias(datos.preferencias);
    montarShell();
    navegar();
  }

  async function cerrarSesion() {
    if (!sesionIniciada()) return;
    try {
      const datos = await N.api("POST", "/api/sesion/salir", { cuerpo: {} });
      detenerActualizacion();
      reiniciarEstadoDeSesion();
      N.estado.sesion = datos;
      N.aplicarPreferencias(datos.preferencias);
      mostrarAcceso(datos);
      N.aviso("ok", "Sesión cerrada", "Ha salido de la interfaz.");
    } catch (fallo) {
      // Si la sesión ya caducó, el aviso de caducidad ya ha vuelto al acceso.
      if (sesionIniciada()) N.aviso("error", "No se pudo cerrar la sesión", fallo.message);
    }
  }

  /* Cambio de la contraseña propia: pide la actual, la nueva, su repetición y la confirmación. Al
     cambiarla, el servidor cierra todas las sesiones de la cuenta y la interfaz vuelve al acceso. */
  async function cambiarContrasena() {
    if (!sesionIniciada()) return;
    const actual = N.el("input", {
      type: "password", id: "pc-actual", name: "contrasena_actual", autocomplete: "current-password", required: true, maxlength: "256",
    });
    const nueva = N.el("input", {
      type: "password", id: "pc-nueva", name: "contrasena_nueva", autocomplete: "new-password", required: true, maxlength: "256",
    });
    const repetida = N.el("input", {
      type: "password", id: "pc-repetida", name: "contrasena_repetida", autocomplete: "new-password", required: true, maxlength: "256",
    });
    const confirmada = N.el("input", { type: "checkbox", id: "pc-confirmado", name: "confirmado", required: true });
    const error = N.el("div", { class: "alerta peligro", role: "alert", hidden: true });
    const mostrarError = (texto) => {
      error.textContent = texto;
      error.hidden = false;
    };
    const limpiar = () => {
      actual.value = "";
      nueva.value = "";
      repetida.value = "";
    };
    let cerrarModal = () => {};
    const boton = N.el("button", {
      class: "btn btn-primario", type: "submit", form: "form-cambio-contrasena", text: "Cambiar contraseña",
    });
    const formulario = N.el(
      "form",
      {
        id: "form-cambio-contrasena",
        class: "campo",
        onsubmit: async (evento) => {
          evento.preventDefault();
          if (!actual.value || !nueva.value || !repetida.value) {
            mostrarError("Complete las tres contraseñas.");
            return;
          }
          if (nueva.value !== repetida.value) {
            mostrarError("Las contraseñas nuevas no coinciden.");
            return;
          }
          boton.disabled = true;
          try {
            const datos = await N.api("POST", "/api/sesion/contrasena", {
              cuerpo: {
                contrasena_actual: actual.value,
                contrasena_nueva: nueva.value,
                contrasena_repetida: repetida.value,
                confirmado: confirmada.checked,
              },
            });
            limpiar();
            cerrarModal();
            detenerActualizacion();
            reiniciarEstadoDeSesion();
            N.estado.sesion = datos;
            N.aplicarPreferencias(datos.preferencias);
            mostrarAcceso(datos);
            N.aviso("ok", "Contraseña cambiada", "Vuelva a entrar con la contraseña nueva.");
          } catch (fallo) {
            limpiar();
            mostrarError(fallo.message);
            actual.focus();
          } finally {
            boton.disabled = false;
          }
        },
      },
      N.el("label", { for: "pc-actual", text: "Contraseña actual" }),
      actual,
      N.el("label", { for: "pc-nueva", text: "Contraseña nueva" }),
      nueva,
      N.el("label", { for: "pc-repetida", text: "Repita la contraseña nueva" }),
      repetida,
      N.el(
        "label",
        { class: "casilla" },
        confirmada,
        " Confirmo el cambio. Se cerrarán todas las sesiones de mi cuenta."
      )
    );
    const { cerrar } = N.modal({
      titulo: "Cambiar mi contraseña",
      cuerpo: [error, formulario],
      pie: (cerrar_) => [
        N.el("button", {
          class: "btn", type: "button", text: "Cancelar",
          onclick: () => {
            limpiar();
            cerrar_();
          },
        }),
        boton,
      ],
    });
    cerrarModal = cerrar;
    actual.focus();
  }

  /* ---- Arranque ----------------------------------------------------------------------------- */

  async function arrancar(aviso = null) {
    try {
      const datos = await N.api("GET", "/api/sesion");
      N.estado.sesion = datos;
      N.aplicarPreferencias(datos.preferencias);
      if (datos.autenticado) {
        montarShell();
        navegar();
      } else {
        mostrarAcceso(datos);
      }
      if (aviso) N.aviso(aviso.tipo, aviso.titulo, aviso.detalle);
    } catch (_fallo) {
      N.pintar(
        raiz,
        N.el(
          "main",
          { class: "acceso" },
          N.el(
            "section",
            { class: "acceso-tarjeta" },
            N.alerta("peligro", "No se pudo conectar con el proceso de NATXAJO. Compruebe que sigue en marcha y recargue la página.")
          )
        )
      );
    }
  }

  /* La API responde 401 cuando la sesión caduca. Volvemos al acceso una sola vez: la primera
     respuesta limpia el estado, así que las siguientes no repiten el aviso. */
  document.addEventListener("natxajo:sesion-caducada", () => {
    if (!sesionIniciada()) return;
    detenerActualizacion();
    reiniciarEstadoDeSesion();
    shell = null;
    N.estado.sesion = null;
    arrancar({ tipo: "error", titulo: "La sesión ha caducado", detalle: "Inicie sesión de nuevo para continuar." });
  });

  /* Una interacción real vuelve a contar como actividad: las lecturas siguientes ya renuevan la
     sesión. Se registra en fase de captura para ejecutarse antes que los manejadores de la página. */
  function marcarInteraccion() {
    N.estado.refrescoAutomatico = false;
  }
  ["pointerdown", "keydown", "submit"].forEach((tipo) => {
    document.addEventListener(tipo, marcarInteraccion, true);
  });

  window.addEventListener("hashchange", () => {
    marcarInteraccion();
    if (sesionIniciada()) navegar();
  });

  document.addEventListener("keydown", (evento) => {
    if (evento.key === "Escape" && shell && shell.app.classList.contains("menu-abierto")) {
      cerrarMenu();
    }
  });

  arrancar();
})();
