/* Editor de formularios de prueba: crear o editar, administrar campos personalizados, previsualizar y guardar.
 *
 * La interfaz solo ayuda a rellenar. El servidor valida cada envío con el mismo parser que usa el motor,
 * así que un formulario mal formado se rechaza con su motivo. Todo el contenido se escribe como texto
 * (nunca como HTML): etiquetas, nombres y opciones son datos. Guardar es una acción crítica: pide
 * confirmación y, si el servidor lo exige, reautenticación.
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

  // Campos personalizados. Los límites coinciden con el servidor (pruebas/modelo.py y esquema.py).
  const TIPOS_CAMPO = [
    ["texto", "Texto"],
    ["correo", "Correo"],
    ["numero", "Número"],
    ["seleccion", "Selección"],
    ["fecha", "Fecha"],
    ["booleano", "Booleano (verdadero o falso)"],
  ];
  const MAX_CAMPOS = 20;
  const MAX_OPCIONES = 50;
  const MAX_ETIQUETA = 80;
  const MAX_TEXTO = 1000;
  const PATRON_NOMBRE = /^[A-Za-z_][A-Za-z0-9_.\-]{0,63}$/;
  const PATRON_NUMERO = /^-?\d{1,15}(\.\d{1,6})?$/;
  const PATRON_FECHA = /^\d{4}-\d{2}-\d{2}$/;
  const CONTROL = /[\u0000-\u001f\u007f]/;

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

  function copia(objeto) {
    return JSON.parse(JSON.stringify(objeto));
  }

  function identificadorNuevo(usados) {
    let id;
    do {
      id = "campo-" + Math.random().toString(36).slice(2, 8);
    } while (usados.has(id));
    return id;
  }

  function nombreUnico(base, usados) {
    const raiz = base.slice(0, 56);
    let nombre = raiz;
    let n = 2;
    while (usados.has(nombre)) {
      nombre = `${raiz}_${n}`;
      n += 1;
    }
    return nombre;
  }

  function etiquetaDeTipo(tipo) {
    const hallado = TIPOS_CAMPO.find(([valor]) => valor === tipo);
    return hallado ? hallado[1] : tipo;
  }

  /* Reglas de la interfaz para un campo. El servidor repite todas estas comprobaciones al guardar. */
  function validarCampo(c, otros, reservados) {
    const errores = [];
    if (!PATRON_NOMBRE.test(c.nombre)) {
      errores.push("El nombre interno empieza por letra o guion bajo y usa letras, números, guion bajo, punto o guion (máximo 64).");
    } else if (reservados.has(c.nombre)) {
      errores.push(`El nombre «${c.nombre}» ya lo usa identidad, contraseña, un campo adicional, el token o el segundo factor.`);
    } else if (otros.some((o) => o.nombre === c.nombre)) {
      errores.push(`Ya hay otro campo con el nombre «${c.nombre}».`);
    }
    if (c.etiqueta.length < 1 || c.etiqueta.length > MAX_ETIQUETA || CONTROL.test(c.etiqueta)) {
      errores.push("La etiqueta debe tener de 1 a 80 caracteres, sin caracteres de control.");
    }
    if (c.tipo === "texto") {
      const minimo = c.longitud_minima;
      const maximo = c.longitud_maxima;
      if (minimo !== undefined && (minimo < 0 || minimo > MAX_TEXTO)) errores.push("La longitud mínima debe estar entre 0 y 1000.");
      if (maximo !== undefined && (maximo < 0 || maximo > MAX_TEXTO)) errores.push("La longitud máxima debe estar entre 0 y 1000.");
      if (minimo !== undefined && maximo !== undefined && minimo > maximo) errores.push("La longitud mínima supera a la máxima.");
    }
    if (c.tipo === "numero") {
      if (c.minimo !== undefined && !PATRON_NUMERO.test(c.minimo)) errores.push("El mínimo debe ser un número decimal (por ejemplo 18 o 0,5 con punto: 0.5).");
      if (c.maximo !== undefined && !PATRON_NUMERO.test(c.maximo)) errores.push("El máximo debe ser un número decimal (por ejemplo 99 o 9.5).");
      if (c.minimo !== undefined && c.maximo !== undefined && PATRON_NUMERO.test(c.minimo) && PATRON_NUMERO.test(c.maximo) && Number(c.minimo) > Number(c.maximo)) {
        errores.push("El mínimo supera al máximo.");
      }
    }
    if (c.tipo === "fecha") {
      if (c.fecha_minima !== undefined && !PATRON_FECHA.test(c.fecha_minima)) errores.push("La fecha mínima no es válida.");
      if (c.fecha_maxima !== undefined && !PATRON_FECHA.test(c.fecha_maxima)) errores.push("La fecha máxima no es válida.");
      if (c.fecha_minima !== undefined && c.fecha_maxima !== undefined && c.fecha_minima > c.fecha_maxima) {
        errores.push("La fecha mínima es posterior a la máxima.");
      }
    }
    if (c.tipo === "seleccion") {
      const lista = c.opciones || [];
      if (lista.length < 1) errores.push("Añada al menos una opción.");
      if (lista.length > MAX_OPCIONES) errores.push("Un campo admite como máximo 50 opciones.");
      const valores = lista.map((o) => o.valor);
      if (valores.some((v) => v === "" || v.length > 80 || CONTROL.test(v))) {
        errores.push("Cada opción necesita un valor de 1 a 80 caracteres, sin caracteres de control.");
      }
      if (new Set(valores).size !== valores.length) errores.push("Hay opciones con el mismo valor.");
      const etiquetas = lista.map((o) => o.etiqueta.toLocaleLowerCase());
      if (new Set(etiquetas).size !== etiquetas.length) errores.push("Hay opciones con la misma etiqueta.");
      if (lista.some((o) => o.etiqueta.length < 1 || o.etiqueta.length > MAX_ETIQUETA)) {
        errores.push("La etiqueta de cada opción tiene de 1 a 80 caracteres.");
      }
      if (c.predeterminado !== undefined && !valores.includes(c.predeterminado)) {
        errores.push("El predeterminado debe ser una de las opciones.");
      }
    }
    return errores;
  }

  /* Editor de un campo. Se muestra dentro del mismo diálogo, así no hay diálogos anidados.
   * Devuelve el nodo y no guarda nada hasta que el usuario acepta. */
  function editorCampo({ original, otros, reservados, identificador, alAceptar, alCancelar }) {
    const base = original || { tipo: "texto", obligatorio: false, activo: true };
    const nombre = entrada("campo-nombre", base.nombre || "", { maxlength: "64" });
    const etiqueta = entrada("campo-etiqueta", base.etiqueta || "", { maxlength: String(MAX_ETIQUETA) });
    const tipo = N.el("select", { id: "campo-tipo" }, opciones(TIPOS_CAMPO, base.tipo));
    const obligatorio = casilla("campo-obligatorio", base.obligatorio === true, "Obligatorio");
    const activo = casilla("campo-activo", base.activo !== false, "Activo");
    const predeterminado = entrada("campo-predeterminado", base.predeterminado || "", { maxlength: String(MAX_TEXTO) });

    const longMin = numero("campo-longitud-minima", base.longitud_minima ?? "");
    const longMax = numero("campo-longitud-maxima", base.longitud_maxima ?? "");
    longMin.removeAttribute("min");
    longMax.removeAttribute("min");
    const minimo = entrada("campo-minimo", base.minimo ?? "", { inputmode: "decimal", maxlength: "24" });
    const maximo = entrada("campo-maximo", base.maximo ?? "", { inputmode: "decimal", maxlength: "24" });
    const fechaMin = entrada("campo-fecha-minima", base.fecha_minima || "", { type: "date" });
    const fechaMax = entrada("campo-fecha-maxima", base.fecha_maxima || "", { type: "date" });

    const filasOpcion = N.el("div", { class: "columna", id: "campo-opciones" });
    const anadirOpcion = (valor, texto) => {
      const v = entrada(null, valor, { maxlength: "80", "aria-label": "Valor de la opción" });
      const t = entrada(null, texto, { maxlength: String(MAX_ETIQUETA), "aria-label": "Etiqueta de la opción" });
      const quitar = N.el("button", { class: "btn", type: "button", text: "Quitar opción", onclick: () => fila.remove() });
      const fila = N.el("div", { class: "filtros" }, v, t, quitar);
      fila.__valor = v;
      fila.__texto = t;
      filasOpcion.appendChild(fila);
    };
    (base.opciones || []).forEach((o) => anadirOpcion(o.valor, o.etiqueta));
    const botonOpcion = N.el("button", { class: "btn", type: "button", text: "Añadir opción", onclick: () => anadirOpcion("", "") });

    const bloqueTexto = N.el("div", { class: "rejilla" },
      campo("Longitud mínima", longMin), campo("Longitud máxima", longMax));
    const bloqueNumero = N.el("div", { class: "rejilla" },
      campo("Mínimo", minimo, "Decimal con punto. Vacío: sin límite."), campo("Máximo", maximo, "Decimal con punto. Vacío: sin límite."));
    const bloqueFecha = N.el("div", { class: "rejilla" },
      campo("Fecha mínima", fechaMin), campo("Fecha máxima", fechaMax));
    const bloqueSeleccion = N.el("div", { class: "columna" },
      N.el("p", { class: "ayuda", text: "Valores que se envían y etiquetas que se muestran. Sin valores ni etiquetas repetidos." }),
      filasOpcion, botonOpcion);
    const errores = N.el("div", { class: "columna" });

    const sincronizar = () => {
      const t = tipo.value;
      bloqueTexto.hidden = t !== "texto";
      bloqueNumero.hidden = t !== "numero";
      bloqueFecha.hidden = t !== "fecha";
      bloqueSeleccion.hidden = t !== "seleccion";
    };
    tipo.addEventListener("change", sincronizar);
    sincronizar();

    const numeroONulo = (nodo) => (nodo.value === "" ? undefined : Number(nodo.value));
    const textoONulo = (nodo) => (nodo.value.trim() === "" ? undefined : nodo.value.trim());

    const construirCampo = () => {
      const c = {
        id: original ? original.id : identificador,
        nombre: nombre.value.trim(),
        etiqueta: etiqueta.value.trim(),
        tipo: tipo.value,
        obligatorio: obligatorio.querySelector("input").checked,
        activo: activo.querySelector("input").checked,
      };
      const pred = textoONulo(predeterminado);
      if (pred !== undefined) c.predeterminado = pred;
      if (c.tipo === "texto") {
        const lmin = numeroONulo(longMin);
        const lmax = numeroONulo(longMax);
        if (lmin !== undefined) c.longitud_minima = lmin;
        if (lmax !== undefined) c.longitud_maxima = lmax;
      }
      if (c.tipo === "numero") {
        const mn = textoONulo(minimo);
        const mx = textoONulo(maximo);
        if (mn !== undefined) c.minimo = mn;
        if (mx !== undefined) c.maximo = mx;
      }
      if (c.tipo === "fecha") {
        const fmin = textoONulo(fechaMin);
        const fmax = textoONulo(fechaMax);
        if (fmin !== undefined) c.fecha_minima = fmin;
        if (fmax !== undefined) c.fecha_maxima = fmax;
      }
      if (c.tipo === "seleccion") {
        c.opciones = Array.from(filasOpcion.children).map((fila) => ({
          valor: fila.__valor.value.trim(),
          etiqueta: fila.__texto.value.trim(),
        }));
      }
      return c;
    };

    const aceptar = () => {
      let c;
      try {
        c = construirCampo();
      } catch (fallo) {
        N.pintar(errores, [N.alerta("peligro", fallo.message)]);
        return;
      }
      const motivos = validarCampo(c, otros, reservados);
      if (motivos.length > 0) {
        N.pintar(errores, motivos.map((m) => N.alerta("peligro", m)));
        return;
      }
      alAceptar(c);
    };

    const nodo = N.el("fieldset", { class: "seccion", id: "formulario-campo-editor" },
      N.el("legend", { text: original ? "Editar campo" : "Nuevo campo" }),
      N.el("div", { class: "rejilla" },
        campo("Etiqueta visible", etiqueta, "Lo que ve el operador. Puede contener cualquier texto."),
        campo("Nombre interno", nombre, "Nombre del campo en la solicitud. No puede repetirse ni coincidir con los campos del formulario.")),
      N.el("div", { class: "rejilla" },
        campo("Tipo de dato", tipo),
        campo("Predeterminado", predeterminado, "Opcional. Valor que se envía en la línea base.")),
      N.el("div", { class: "filtros" }, obligatorio, activo),
      bloqueTexto, bloqueNumero, bloqueFecha, bloqueSeleccion,
      errores,
      N.el("div", { class: "filtros" },
        N.el("button", { class: "btn btn-primario", type: "button", text: "Aceptar campo", onclick: aceptar }),
        N.el("button", { class: "btn", type: "button", text: "Cancelar", onclick: alCancelar })));
    return nodo;
  }

  /* Construye los controles del formulario y devuelve una función que lee su contenido. */
  function construir(inicial, modo) {
    const id = entrada("formulario-id", inicial.id, { maxlength: "40", readonly: modo === "editar" });
    const tipo = N.el("select", { id: "formulario-tipo" }, opciones(TIPOS, inicial.tipo));
    const metodo = N.el("select", { id: "formulario-metodo" }, opciones([["POST", "POST (formulario)"], ["GET", "GET (consulta)"]], inicial.metodo || "POST"));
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

    // Campos personalizados: estado en memoria, editor en panel, lista ordenada.
    const campos = (inicial.campos_personalizados || []).map((c) => copia(c));
    const listaCampos = N.el("div", { class: "columna", id: "formulario-campos", role: "list" });
    const panelCampo = N.el("div", { class: "columna" });
    panelCampo.hidden = true;
    const botonNuevoCampo = N.el("button", { class: "btn", type: "button", id: "formulario-campo-nuevo", text: "Añadir campo" });

    const casillaCsrf = csrfCasilla.querySelector("input");
    const casillaOblIdentidad = obligIdentidad.querySelector("input");
    const casillaOblClave = obligClave.querySelector("input");
    const sincronizar = () => { mfaBloque.hidden = tipo.value !== TIPO_MFA; };
    tipo.addEventListener("change", sincronizar);
    casillaCsrf.addEventListener("change", () => { csrfBloque.hidden = !casillaCsrf.checked; });
    sincronizar();

    const reservadosActuales = () => {
      const reservados = new Set([campoIdentidad.value.trim(), campoClave.value.trim()]);
      for (const fila of filasExtra.children) {
        const clave = fila.__clave.value.trim();
        if (clave !== "") reservados.add(clave);
      }
      if (casillaCsrf.checked) reservados.add(csrfCampo.value.trim());
      if (tipo.value === TIPO_MFA) reservados.add(mfaCampo.value.trim());
      return reservados;
    };

    const cerrarPanel = () => {
      panelCampo.hidden = true;
      N.pintar(panelCampo, []);
    };

    const abrirEditor = (indice) => {
      const original = indice >= 0 ? campos[indice] : null;
      const otros = campos.filter((_, i) => i !== indice);
      const usados = new Set(campos.map((c) => c.id));
      const editor = editorCampo({
        original,
        otros,
        reservados: reservadosActuales(),
        identificador: identificadorNuevo(usados),
        alAceptar: (c) => {
          if (indice >= 0) campos[indice] = c;
          else campos.push(c);
          cerrarPanel();
          pintarLista();
        },
        alCancelar: cerrarPanel,
      });
      panelCampo.hidden = false;
      N.pintar(panelCampo, [editor]);
      const primero = editor.querySelector("input, select");
      if (primero) primero.focus();
    };

    const duplicar = (indice) => {
      if (campos.length >= MAX_CAMPOS) return;
      const origen = campos[indice];
      const usados = new Set(campos.map((c) => c.nombre));
      const copiaCampo = copia(origen);
      copiaCampo.id = identificadorNuevo(new Set(campos.map((c) => c.id)));
      copiaCampo.nombre = nombreUnico(origen.nombre + "_copia", usados);
      copiaCampo.etiqueta = origen.etiqueta.slice(0, MAX_ETIQUETA - 8) + " (copia)";
      campos.splice(indice + 1, 0, copiaCampo);
      pintarLista();
    };

    const mover = (indice, desplazamiento) => {
      const destino = indice + desplazamiento;
      if (destino < 0 || destino >= campos.length) return;
      [campos[indice], campos[destino]] = [campos[destino], campos[indice]];
      pintarLista();
    };

    const eliminar = async (indice) => {
      const ok = await N.confirmar({
        titulo: "Eliminar campo",
        texto: `Se quita «${campos[indice].etiqueta}» del formulario. El cambio se guarda solo al guardar el formulario.`,
        etiqueta: "Eliminar campo",
        peligro: true,
      });
      if (!ok) return;
      campos.splice(indice, 1);
      cerrarPanel();
      pintarLista();
    };

    const filaCampo = (c, indice) => {
      const botones = [
        N.el("button", { class: "btn", type: "button", text: "Editar", "aria-label": `Editar ${c.etiqueta}`, onclick: () => abrirEditor(indice) }),
        N.el("button", { class: "btn", type: "button", text: "Duplicar", "aria-label": `Duplicar ${c.etiqueta}`, onclick: () => duplicar(indice) }),
        N.el("button", { class: "btn", type: "button", text: "Subir", "aria-label": `Subir ${c.etiqueta}`, onclick: () => mover(indice, -1) }),
        N.el("button", { class: "btn", type: "button", text: "Bajar", "aria-label": `Bajar ${c.etiqueta}`, onclick: () => mover(indice, 1) }),
        N.el("button", { class: "btn", type: "button", text: c.activo ? "Desactivar" : "Activar", "aria-label": `${c.activo ? "Desactivar" : "Activar"} ${c.etiqueta}`, onclick: () => { campos[indice].activo = !campos[indice].activo; pintarLista(); } }),
        N.el("button", { class: "btn btn-peligro", type: "button", text: "Eliminar", "aria-label": `Eliminar ${c.etiqueta}`, onclick: () => eliminar(indice) }),
      ];
      botones[2].disabled = indice === 0;
      botones[3].disabled = indice === campos.length - 1;
      const estado = [c.obligatorio ? "Obligatorio" : "Opcional", c.activo ? "Activo" : "Inactivo"].join(" · ");
      return N.el("div", { class: "filtros", role: "listitem" },
        N.el("strong", { text: `${indice + 1}. ${c.etiqueta}` }),
        N.el("span", { class: "muted", text: `${c.nombre} · ${etiquetaDeTipo(c.tipo)} · ${estado}` }),
        ...botones);
    };

    const pintarLista = () => {
      const filas = campos.map((c, i) => filaCampo(c, i));
      N.pintar(listaCampos, filas.length > 0
        ? filas
        : [N.el("p", { class: "muted", text: "Este formulario no tiene campos personalizados." })]);
      botonNuevoCampo.disabled = campos.length >= MAX_CAMPOS;
    };
    botonNuevoCampo.addEventListener("click", () => abrirEditor(-1));
    pintarLista();

    const botonExtra = N.el("button", { class: "btn", type: "button", text: "Añadir campo adicional", onclick: () => anadirExtra("", "") });

    const controles = N.el("div", { class: "columna" },
      N.el("fieldset", { class: "seccion" }, N.el("legend", { text: "Identificación" }),
        campo("Identificador", id, "Letras, números y guiones. No se cambia al editar."),
        campo("Tipo de formulario", tipo),
        campo("Método de envío", metodo, "GET solo si la aplicación recibe los datos en la consulta."),
        campo("Ruta del formulario", ruta)),
      N.el("fieldset", { class: "seccion" }, N.el("legend", { text: "Campos" }),
        campo("Nombre del campo de usuario o identidad", campoIdentidad),
        campo("Nombre del campo de contraseña", campoClave),
        N.el("div", { class: "rejilla" },
          N.el("div", { class: "columna" }, obligIdentidad, campo("Longitud mínima", minIdentidad), campo("Longitud máxima", maxIdentidad)),
          N.el("div", { class: "columna" }, obligClave, campo("Longitud mínima", minClave), campo("Longitud máxima", maxClave)))),
      N.el("fieldset", { class: "seccion" }, N.el("legend", { text: "Campos personalizados" }),
        N.el("p", { class: "ayuda", text: `Hasta ${MAX_CAMPOS} campos. Un campo desactivado no se envía ni se prueba. Los obligatorios deben estar presentes y no vacíos; los opcionales pueden omitirse.` }),
        listaCampos,
        N.el("div", { class: "filtros" }, botonNuevoCampo),
        panelCampo),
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
        metodo: metodo.value,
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
        campos_personalizados: campos.map((c, i) => Object.assign(copia(c), { orden: i })),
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
        metodo: detalle.metodo || "POST",
        campos_personalizados: detalle.campos_personalizados || [],
      };
    }
    return {
      id: "", tipo: "usuario_contrasena", ruta: "", metodo: "POST",
      campos: { identidad: "usuario", contrasena: "clave" },
      longitudes: { identidad: [2, 32], contrasena: [1, 64] },
      extra: {}, csrf: null, mfa: null, campos_personalizados: [],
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
