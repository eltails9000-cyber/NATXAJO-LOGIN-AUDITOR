"""NATXAJO-LOGIN-AUDITOR: plataforma modular de auditoría defensiva de autenticación."""

# Versión del producto. 0.2.0-pre.1 es una PRE-RELEASE: no es estable ni apta para producción.
# En PEP 440 (pyproject.toml) se escribe 0.2.0rc1; ambas formas son la misma versión.
__version__ = "0.2.0-pre.1"
PRE_RELEASE = True
IDENTIFICACION_PRERELEASE = "NATXAJO LOGIN AUDITOR 0.2.0 PRE-RELEASE"
ESTADO_PRERELEASE = "STATUS: NOT PRODUCTION READY"
ADVERTENCIA_PRERELEASE = (
    "This is a pre-release version intended for testing and evaluation. "
    "It is not recommended for production environments."
)

# Línea de compatibilidad del núcleo. Los manifiestos declaran `compatible_kernel` contra este valor
# (patrones 0.1.0 o 0.1.x), y la validación de versiones exige SEMVER puro, sin sufijo de
# pre-release. Sigue en 0.1.0 porque esta versión no cambia ningún contrato de manifiestos ni de
# plugins. No es la versión del producto: ver docs/arquitectura.md, decisión D13.
KERNEL_VERSION = "0.1.0"
