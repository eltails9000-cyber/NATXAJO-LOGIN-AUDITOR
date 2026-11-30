/* Editor de formularios de prueba: crear o editar, previsualizar y guardar.
 *
 * La interfaz solo ayuda a rellenar. El servidor valida cada envío con el mismo parser que usa el
 * motor, así que un formulario mal formado se rechaza con su motivo. Todo el contenido se escribe
 * como texto (nunca como HTML). Guardar es una acción crítica: pide confirmación y, si el servidor
 * lo exige, reautenticación.
 */
(function () {
  "use strict";

  const N = window.NATXAJO;

  const TIPOS = [
    ["usuario_contrasena", "Usuario y contraseña"],
    ["correo_contrasena", "Correo y contraseña"],
    ["nombre_usuario_contrasena", "Nombre de usuario y contraseña"],
    ["identificador_contrasena", "Identificador y contraseña"],
    ["usuario_contrasena_mfa", "Usuario, contraseña y código de prueba (MFA)"],
  ];
  const TIPO_MFA = "usuario_contrasena_mfa";
  const MAX_EXTRAS = 10;

  function lineas(texto) {
    return texto.split("\n").map((l) => l.trim()).filter((l) => l !== "");
  }

  function opciones(lista, seleccionado) {
    return lista.map(([valor, texto]) => {
      const nodo = N.el("option", { value: valor, text: texto });
      if (valor === seleccionado) nodo.selected = true;
      return nodo;
    });
  }

  function campo(etiqueta, control, ayuda) {
    return N.el("div", { class: "campo" },
      N.el("label", { for: control.id, text: etiqueta }),
      control,
      ayuda ? N.el("span", { class: "ayuda", text: ayuda }) : null);
  }

  function entrada(id, valor, extra) {
    const propiedades = Object.assign(id ? { id } : {}, { type: "text", autocomplete: "off" }, extra || {});
    const nodo = N.el("input", propiedades);
    nodo.value = valor || "";
    return nodo;
  }

  function numero(id, valor) {
    const nodo = N.el("input", { id, type: "number", min: "0", max: "1024", step: "1" });
    nodo.value = String(valor);
    return nodo;
  }

  function casilla(id, marcada, etiqueta) {
    const nodo = N.el("input", { id, type: "checkbox" });
    nodo.checked = marcada;
    return N.el("label", { class: "casilla", for: id }, nodo, N.el("span", { text: etiqueta }));
  }

  function areaTexto(id, valores, etiqueta, ayuda) {
    const nodo = N.el("textarea", { id, rows: "3", maxlength: "2000" });
    nodo.value = (valores || []).join("\n");
    return campo(etiqueta, nodo, ayuda);
  }

  /* Construye los controles del formulario y devuelve una función que lee su contenido. */
  function construir(inicial, modo) {
    const id = entrada("formulario-id", inicial.id, { maxlength: "40", readonly: modo === "editar" });
    const tipo = N.el("select", { id: "formulario-tipo" }, opciones(TIPOS, inicial.tipo));
    const ruta = entrada("formulario-ruta", inicial.ruta, { maxlength: "200", placeholder: "/login" });
    const campoIdentidad = entrada("formulario-campo-identidad", inicial.campos.identidad, { maxlength: "40" });
    const campoClave = entrada("formulario-campo-contrasena", inicial.campos.contrasena, { maxlength: "40" });

    const rangos = inicial.longitudes;
    const minIdentidad = numero("formulario-min-identidad", rangos.identidad[0]);
    const maxIdentidad = numero("formulario-max-identidad", rangos.identidad[1]);
    const minClave = numero("formulario-min-contrasena", rangos.contrasena[0]);
    const maxClave = numero("formulario-max-contrasena", rangos.contrasena[1]);
    const obligIdentidad = casilla("formulario-oblig-identidad", rangos.identidad[0] >= 1, "Campo obligatorio");
    const obligClave = casilla("formulario-oblig-contrasena", rangos.contrasena[0] >= 1, "Campo obligatorio");

    const filasExtra = N.el("div", { class: "columna", id: "formulario-extra" });
    const anadirExtra = (clave, valor) => {
      if (filasExtra.children.length >= MAX_EXTRAS) return;
      const k = entrada(null, clave, { maxlength: "40", "aria-label": "Nombre del campo adicional" });
      const v = entrada(null, valor, { maxlength: "200", "aria-label": "Valor del campo adicional" });
      const quitar = N.el("button", { class: "btn", type: "button", text: "Quitar", onclick: () => fila.remove() });
      const fila = N.el("div", { class: "filtros" }, k, v, quitar);
      fila.__clave = k;
      fila.__valor = v;
      filasExtra.appendChild(fila);
    };
    Object.entries(inicial.extra || {}).forEach(([clave, valor]) => anadirExtra(clave, valor));

    const usaCsrf = inicial.csrf !== null && inicial.csrf !== undefined;
    const csrfCasilla = casilla("formulario-usa-csrf", usaCsrf, "Usa token CSRF en la página de login");
    const csrfCampo = entrada("formulario-csrf-campo", usaCsrf ? inicial.csrf.campo : "csrf_token", { maxlength: "40" });
    const csrfPagina = entrada("formulario-csrf-pagina", usaCsrf ? inicial.csrf.pagina : "", { maxlength: "200", placeholder: "/login" });
    const csrfBloque = N.el("div", { class: "columna" }, campo("Campo del token", csrfCampo), campo("Página que lo contiene", csrfPagina));
    csrfBloque.hidden = !usaCsrf;

    const mfa = inicial.mfa || { campo: "codigo", ruta: "/verificar", marcador: "" };
    const mfaCampo = entrada("formulario-mfa-campo", mfa.campo, { maxlength: "40" });
    const mfaRuta = entrada("formulario-mfa-ruta", mfa.ruta, { maxlength: "200", placeholder: "/verificar" });
    const mfaMarcador = entrada("formulario-mfa-marcador", mfa.marcador, { maxlength: "120" });
    const mfaBloque = N.el("div", { class: "columna", id: "formulario-mfa" },
      campo("Campo del código", mfaCampo),
      campo("Ruta del segundo factor", mfaRuta),
      campo("Texto que muestra la página de desafío", mfaMarcador, "Identifica la página del segundo factor."));

    const respuesta = inicial.respuesta;
    const exito = areaTexto("formulario-exito", respuesta.exito, "Texto de éxito", "Uno por línea. Al menos uno.");
    const fallo = areaTexto("formulario-fallo", respuesta.fallo, "Textos de fallo", "Uno por línea. Al menos uno.");
    const bloqueo = areaTexto("formulario-bloqueo", respuesta.bloqueo, "Textos de bloqueo", "Uno por línea. Opcional.");
    const rutaLogin = entrada("formulario-ruta-login", respuesta.ruta_login, { maxlength: "200", placeholder: "/login" });

    const casillaCsrf = csrfCasilla.querySelector("input");
    const casillaOblIdentidad = obligIdentidad.querySelector("input");
    const casillaOblClave = obligClave.querySelector("input");
    const sincronizar = () => { mfaBloque.hidden = tipo.value !== TIPO_MFA; };
    tipo.addEventListener("change", sincronizar);
    casillaCsrf.addEventListener("change", () => { csrfBloque.hidden = !casillaCsrf.checked; });
    sincronizar();

    const botonExtra = N.el("button", { class: "btn", type: "button", text: "Añadir campo adicional", onclick: () => anadirExtra("", "") });

    const controles = N.el("div", { class: "columna" },
      N.el("fieldset", { class: "seccion" }, N.el("legend", { text: "Identificación" }),
        campo("Identificador", id, "Letras, números y guiones. No se cambia al editar."),
        campo("Tipo de formulario", tipo),
        campo("Ruta del formulario", ruta)),
      N.el("fieldset", { class: "seccion" }, N.el("legend", { text: "Campos" }),
        campo("Nombre del campo de usuario o identidad", campoIdentidad),
        campo("Nombre del campo de contraseña", campoClave),
        N.el("div", { class: "rejilla" },
          N.el("div", { class: "columna" }, obligIdentidad, campo("Longitud mínima", minIdentidad), campo("Longitud máxima", maxIdentidad)),
          N.el("div", { class: "columna" }, obligClave, campo("Longitud mínima", minClave), campo("Longitud máxima", maxClave)))),
      N.el("fieldset", { class: "seccion" }, N.el("legend", { text: "Campos adicionales" }),
        N.el("p", { class: "ayuda", text: "Valores fijos que se envían con cada solicitud. Máximo " + MAX_EXTRAS + "." }),
        filasExtra, botonExtra),
      N.el("fieldset", { class: "seccion" }, N.el("legend", { text: "Token CSRF" }), csrfCasilla, csrfBloque),
      N.el("fieldset", { class: "seccion" }, N.el("legend", { text: "Segundo factor" }),
        N.el("p", { class: "ayuda", text: "Solo para el tipo de MFA. El código de prueba se toma del entorno, nunca de este formulario." }),
        mfaBloque),
      N.el("fieldset", { class: "seccion" }, N.el("legend", { text: "Respuestas esperadas" }),
        exito, fallo, bloqueo, campo("Ruta de la página de login", rutaLogin)));

    const minimo = (nodo, obligatorio) => {
      const valor = Number(nodo.value);
      return obligatorio && valor < 1 ? 1 : valor;
    };

    const leer = () => {
      const extra = {};
      for (const fila of filasExtra.children) {
        const clave = fila.__clave.value.trim();
        if (clave === "") continue;
        if (Object.prototype.hasOwnProperty.call(extra, clave)) {
          throw new Error(`El campo adicional «${clave}» está repetido.`);
        }
        extra[clave] = fila.__valor.value;
      }
      const datos = {
        id: id.value.trim(),
        tipo: tipo.value,
        ruta: ruta.value.trim(),
        campos: { identidad: campoIdentidad.value.trim(), contrasena: campoClave.value.trim() },
        longitudes: {
          identidad: [minimo(minIdentidad, casillaOblIdentidad.checked), Number(maxIdentidad.value)],
          contrasena: [minimo(minClave, casillaOblClave.checked), Number(maxClave.value)],
        },
        extra,
        respuesta: {
          exito: lineas(exito.querySelector("textarea").value),
          fallo: lineas(fallo.querySelector("textarea").value),
          bloqueo: lineas(bloqueo.querySelector("textarea").value),
          ruta_login: rutaLogin.value.trim(),
        },
      };
      if (casillaCsrf.checked) {
        datos.csrf = { campo: csrfCampo.value.trim(), pagina: csrfPagina.value.trim() };
      }
      if (tipo.value === TIPO_MFA) {
        datos.mfa = { campo: mfaCampo.value.trim(), ruta: mfaRuta.value.trim(), marcador: mfaMarcador.value.trim() };
      }
      return datos;
    };

    return { controles, leer };
  }

  function estadoInicial(detalle) {
    if (detalle) {
      return {
        id: detalle.id, tipo: detalle.tipo, ruta: detalle.ruta, campos: detalle.campos,
        longitudes: detalle.longitudes, extra: detalle.extra, csrf: detalle.csrf,
        mfa: detalle.mfa, respuesta: detalle.respuesta,
      };
    }
    return {
      id: "", tipo: "usuario_contrasena", ruta: "",
      campos: { identidad: "usuario", contrasena: "clave" },
      longitudes: { identidad: [2, 32], contrasena: [1, 64] },
      extra: {}, csrf: null, mfa: null,
      respuesta: { exito: [], fallo: [], bloqueo: [], ruta_login: "" },
    };
  }

  /* Abre el editor. `modo` es "crear" o "editar"; al editar, `id` indica el formulario existente. */
  async function abrir({ modo, id, alGuardar }) {
    let detalle = null;
    if (modo === "editar") {
      try {
        const respuesta = await N.api("GET", "/api/pruebas/formulario", { query: { id } });
        detalle = respuesta.formulario;
      } catch (fallo) {
        N.aviso("error", "No se pudo abrir el formulario", fallo.message);
        return;
      }
    }
    const { controles, leer } = construir(estadoInicial(detalle), modo);
    const estado = N.el("div", { class: "columna", role: "status" });
    const salida = N.el("div", { class: "columna" });
    let ocupado = false;

    const previsualizar = async () => {
      if (ocupado) return;
      ocupado = true;
      try {
        const r = await N.api("POST", "/api/acciones/pruebas/formulario/previsualizar", {
          cuerpo: { formulario: leer() },
        });
        N.pintar(estado, []);
        N.pintar(salida, [
          N.el("h3", { text: "Solicitud que se enviaría" }),
          N.el("pre", { class: "codigo", text: JSON.stringify(r.solicitud, null, 2) }),
          N.el("h3", { text: "Casos que genera cada suite" }),
          N.tabla({
            id: "editor-casos",
            buscar: false,
            columnas: [{ clave: "suite", titulo: "Suite" }, { clave: "casos", titulo: "Casos" }],
            filas: Object.entries(r.casos_por_suite).map(([suite, casos]) => ({ suite, casos })),
          }),
          N.el("p", { class: "ayuda", text: "La vista previa no envía ninguna petición." }),
        ]);
      } catch (fallo) {
        N.pintar(salida, []);
        N.pintar(estado, [N.alerta("peligro", fallo.message)]);
      } finally {
        ocupado = false;
      }
    };

    const guardar = async (cerrar, boton) => {
      if (ocupado) return;
      let datos;
      try {
        datos = leer();
      } catch (fallo) {
        N.pintar(estado, [N.alerta("peligro", fallo.message)]);
        return;
      }
      ocupado = true;
      boton.disabled = true;
      try {
        const resultado = await N.accionCritica(
          (confirmado) => N.api("POST", "/api/acciones/pruebas/formulario/guardar", {
            cuerpo: { formulario: datos, modo, confirmado },
          }),
          {
            titulo: modo === "crear" ? "Crear formulario" : "Guardar cambios del formulario",
            texto: "Se reemplaza formularios.json. Antes se guarda una copia del archivo actual. Los demás formularios no cambian.",
            etiqueta: "Guardar formulario",
          },
        );
        if (resultado === null) return;
        N.aviso("ok", "Formulario guardado", `${resultado.formulario}: ${resultado.accion}. Copia previa: ${resultado.respaldo || "no había archivo"}.`);
        cerrar();
        if (alGuardar) alGuardar();
      } catch (fallo) {
        if (fallo && fallo.codigo === "no_autenticado") return;
        N.pintar(estado, [N.alerta("peligro", fallo.message)]);
      } finally {
        ocupado = false;
        boton.disabled = false;
      }
    };

    N.modal({
      titulo: modo === "crear" ? "Nuevo formulario de prueba" : `Editar formulario: ${detalle.id}`,
      cuerpo: [
        N.el("p", { class: "muted", text: "Los cambios se validan en el servidor antes de guardarse." }),
        estado,
        controles,
        salida,
      ],
      pie: (cerrar) => {
        const botonGuardar = N.el("button", { class: "btn btn-primario", type: "button", text: "Guardar", onclick: () => guardar(cerrar, botonGuardar) });
        return [
          N.el("button", { class: "btn", type: "button", text: "Cancelar", onclick: cerrar }),
          N.el("button", { class: "btn", type: "button", text: "Previsualizar", onclick: previsualizar }),
          botonGuardar,
        ];
      },
    });
  }

  N.editorFormulario = { abrir };
})();
