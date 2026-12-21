"""Detección de secretos en texto: formas etiquetadas y fragmentos sin etiqueta.

La detección es heurística. No demuestra que un texto esté libre de secretos: reduce la probabilidad
de que una credencial llegue a la auditoría, a la configuración de formularios o a un mensaje de
error. Hay dos formas:

- Etiquetada: una palabra sensible (token, clave, contraseña, pass, pwd, sid, csrf, credencial,
  authorization, cookie...), también con prefijo como «access_token» o «client_secret», seguida de = o :;
  un parámetro de consulta cuya clave es sensible («?token=», «?code=»; «?mode=ro» no lo es), una cabecera
  «Cookie:» o «Set-Cookie:», o un esquema de autorización («Bearer ...», «Authorization: Basic ...»).
- Sin etiqueta, larga: un fragmento alfanumérico de al menos MINIMO_SIN_ETIQUETA caracteres, con letras y
  dígitos y una entropía de Shannon de al menos ENTROPIA_MINIMA bits por carácter. Un hash o un
  identificador aleatorio de esa longitud también la cumple, así que esta regla solo se aplica a los
  campos de texto libre que se declaran en el catálogo, nunca a hashes ni a identificadores.
- Sin etiqueta, corta: un token de MINIMO_CORTA a MINIMO_SIN_ETIQUETA - 1 caracteres que mezcla
  minúsculas, mayúsculas, dígitos y un símbolo de contraseña (_SIMBOLOS_DE_CONTRASENA), con entropía de al
  menos ENTROPIA_CORTA_MINIMA. Se excluyen rutas, URL y correos (/ \\ : @ < > y punto dentro del token).
  El guion bajo y el signo = no cuentan como símbolo: aparecen en identificadores y en código.

Límites conocidos: una credencial más corta que MINIMO_CORTA, una credencial sin símbolo, o sin mezcla de
mayúsculas y minúsculas, queda fuera; también una credencial con separadores dentro de cada fragmento
largo. Una frase como «la clave: ver anexo» se marca por la forma etiquetada: es un falso positivo que el
catálogo acepta a cambio de no perder credenciales reales.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Final

MINIMO_SIN_ETIQUETA: Final = 20
ENTROPIA_MINIMA: Final = 3.5
# Credencial corta sin etiqueta: un token de 10 a 19 caracteres que mezcla minúsculas, mayúsculas, dígitos y
# un símbolo típico de contraseña. Es la forma de una contraseña generada, y casi ninguna palabra, cifra o
# identificador de texto libre la cumple. Se excluyen rutas, URL y correos, que llevan / : @ o punto.
MINIMO_CORTA: Final = 10
ENTROPIA_CORTA_MINIMA: Final = 3.0
# Sin «=»: aparece en código y en pares clave=valor, y produciría falsos positivos (id="AUT-001", Decimal(1)).
_SIMBOLOS_DE_CONTRASENA: Final = frozenset("!#$%&+?^~")
_CARACTERES_DE_RUTA_O_CORREO: Final = re.compile(r"[/\\:@.<>]")
_BORDES: Final = "\"'`()[]{}<>«»¿¡,;.!?"

# Palabras sensibles. El límite inicial es «no precedida de letra o cifra»: así «access_token», «csrf_token» o
# «client_secret» cuentan (el guion bajo no es letra), pero «inside=» no se confunde con «sid».
# Cookies: «Cookie:» y «Set-Cookie:» llevan sesiones. «phpsessid», «jsessionid» y «xxx_session» son nombres de
# cookie de sesión de frameworks habituales.
_PALABRAS_SENSIBLES: Final = (
    r"token|secret|secreto|passwd|password|passphrase|pass|pwd|contrase[ñn]a|clave|credencial(?:es)?|"
    r"sid|sessionid|session[_-]?id|csrf|api[_-]?key|access[_-]?key|private[_-]?key|authorization|"
    r"cookies?|phpsessid|jsessionid|[a-z0-9]+_session"
)
# Claves de parámetro de consulta sensibles: las palabras sensibles y, además, nombres que en una URL llevan
# un secreto aunque en texto libre no sean palabras sensibles: «code» (código OAuth), «sig» y «signature»
# (URL firmadas), «auth», «key» y «session». Un parámetro cualquiera («?mode=ro», «?pagina=3») no es un secreto.
_PALABRAS_DE_CONSULTA: Final = rf"{_PALABRAS_SENSIBLES}|code|sig|signature|auth|key|session"
# La clave admite una comilla de cierre («"token": "…»), que es la forma en que aparece en JSON.
_CLAVE_ETIQUETADA: Final = rf"(?<![a-z0-9ñ])(?:{_PALABRAS_SENSIBLES})[\"']?\s*[=:]\s*"
# En una consulta, la clave es un segmento completo entre separadores: «?passenger=» no cuenta por «pass»,
# pero «?access_token=» y «?token_type=» sí.
_CLAVE_DE_CONSULTA: Final = (
    rf"[?&](?:[a-z0-9ñ]+[_.-])*(?:{_PALABRAS_DE_CONSULTA})(?:[_.-][a-z0-9ñ]+)*="
)
_ETIQUETADA: Final = re.compile(
    rf"(?i){_CLAVE_ETIQUETADA}\S"
    rf"|{_CLAVE_DE_CONSULTA}\S"
    r"|\bbearer\s+\S"
)
_FRAGMENTO: Final = re.compile(r"[A-Za-z0-9]+")
_TOKEN: Final = re.compile(r"\S+")

# Redacción: lo que marca el detector, lo oculta. La etiqueta se conserva para ver qué faltaba.
MARCA_REDACCION: Final = "[REDACTADO]"
_VALOR_ETIQUETADO: Final = re.compile(rf"(?i)({_CLAVE_ETIQUETADA})\S+")
_VALOR_DE_CONSULTA: Final = re.compile(rf"(?i)({_CLAVE_DE_CONSULTA})\S+")
_VALOR_BEARER: Final = re.compile(r"(?i)(\bbearer\s+)\S+")
# Valor de cualquier parámetro de consulta, sea cual sea su clave: se revisa con _valor_sospechoso.
_PARAMETRO_DE_CONSULTA: Final = re.compile(r"([?&][A-Za-z_][\w.-]*=)([^&\s]+)")
# Una cabecera Cookie o Set-Cookie con pares nombre=valor se oculta entera. Ocultar solo el primer valor
# dejaría a la vista el resto: «a=1; b=2» quedaría como «[REDACTADO] b=2».
_LINEA_COOKIE: Final = re.compile(r"(?i)((?<![a-z0-9ñ])(?:set-)?cookie\s*:\s*)(?=\S+=)[^\r\n]+")
# «Authorization: Basic …» o «Authorization: Digest …»: el esquema se conserva y la credencial, que sigue al
# esquema, se oculta. Oculta solo el primer token dejaría la credencial a la vista.
_VALOR_DE_AUTORIZACION: Final = re.compile(r"(?i)((?<![a-z0-9ñ])authorization\s*:\s*[a-z]+\s+)\S+")


def entropia(texto: str) -> float:
    """Entropía de Shannon del texto, en bits por carácter."""
    if not texto:
        return 0.0
    total = len(texto)
    return -sum((n / total) * math.log2(n / total) for n in Counter(texto).values())


def _fragmento_sospechoso(fragmento: str) -> bool:
    if len(fragmento) < MINIMO_SIN_ETIQUETA:
        return False
    if not any(ch.isalpha() for ch in fragmento) or not any(ch.isdigit() for ch in fragmento):
        return False
    return entropia(fragmento) >= ENTROPIA_MINIMA


def _token_corto_sospechoso(token: str) -> bool:
    limpio = token.strip(_BORDES)
    if not MINIMO_CORTA <= len(limpio) < MINIMO_SIN_ETIQUETA:
        return False
    if _CARACTERES_DE_RUTA_O_CORREO.search(limpio):
        return False
    if not any(ch.islower() for ch in limpio) or not any(ch.isupper() for ch in limpio):
        return False
    if not any(ch.isdigit() for ch in limpio):
        return False
    if not any(ch in _SIMBOLOS_DE_CONTRASENA for ch in limpio):
        return False
    return entropia(limpio) >= ENTROPIA_CORTA_MINIMA


def _valor_sospechoso(valor: str) -> bool:
    """Un valor de parámetro se revisa con las mismas reglas que un token suelto. Así un valor secreto cuenta
    aunque su clave no sea sensible, y un valor corriente («ro», «3», «fecha») no."""
    return _fragmento_sospechoso(valor) or _token_corto_sospechoso(valor)


def tiene_forma_etiquetada(texto: str) -> bool:
    """Palabra sensible con valor, parámetro de consulta sensible o con valor con forma de secreto, cookie,
    o esquema Bearer o Authorization."""
    if _ETIQUETADA.search(texto) is not None:
        return True
    return any(_valor_sospechoso(m.group(2)) for m in _PARAMETRO_DE_CONSULTA.finditer(texto))


def tiene_fragmento_sin_etiqueta(texto: str) -> bool:
    """Un fragmento alfanumérico largo que parece una credencial, o un token corto que mezcla tipos de
    carácter de una contraseña, aunque no lleve etiqueta."""
    if any(_fragmento_sospechoso(fragmento) for fragmento in _FRAGMENTO.findall(texto)):
        return True
    return any(_token_corto_sospechoso(token) for token in _TOKEN.findall(texto))


def tiene_forma_de_secreto(texto: str) -> bool:
    """Cualquiera de las dos formas. Para campos de texto libre y para rutas."""
    return tiene_forma_etiquetada(texto) or tiene_fragmento_sin_etiqueta(texto)


def redactar_texto(texto: str) -> str:
    """Copia del texto en la que cada valor con forma de secreto se sustituye por MARCA_REDACCION.

    Usa las mismas reglas que tiene_forma_de_secreto. No debe aplicarse a hashes ni a identificadores: la
    regla sin etiqueta los marcaría, porque son alfanuméricos largos de entropía alta.
    """
    if not texto:
        return texto
    # Primero las formas que ocupan más de un token (cookies, esquema Authorization), luego las de un valor.
    texto = _LINEA_COOKIE.sub(lambda m: m.group(1) + MARCA_REDACCION, texto)
    texto = _VALOR_DE_AUTORIZACION.sub(lambda m: m.group(1) + MARCA_REDACCION, texto)
    texto = _VALOR_ETIQUETADO.sub(lambda m: m.group(1) + MARCA_REDACCION, texto)
    texto = _VALOR_DE_CONSULTA.sub(lambda m: m.group(1) + MARCA_REDACCION, texto)
    texto = _PARAMETRO_DE_CONSULTA.sub(
        lambda m: m.group(1) + (MARCA_REDACCION if _valor_sospechoso(m.group(2)) else m.group(2)),
        texto,
    )
    texto = _VALOR_BEARER.sub(lambda m: m.group(1) + MARCA_REDACCION, texto)
    texto = _TOKEN.sub(
        lambda m: MARCA_REDACCION if _token_corto_sospechoso(m.group(0)) else m.group(0), texto
    )
    return _FRAGMENTO.sub(
        lambda m: MARCA_REDACCION if _fragmento_sospechoso(m.group(0)) else m.group(0), texto
    )
