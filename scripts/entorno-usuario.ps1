<#
.SYNOPSIS
  Cambios del entorno de usuario de NATXAJO-LOGIN-AUDITOR: la entrada del PATH y NATXAJO_HOME.

.DESCRIPTION
  Se carga con dot-sourcing desde scripts\instalar-natxajo.ps1 y desde las pruebas. No se usa
  [Environment]::SetEnvironmentVariable ni GetEnvironmentVariable para el ambito de usuario: al escribir,
  expanden las referencias %VAR% del valor y cambian su tipo de REG_EXPAND_SZ a REG_SZ. Aqui se lee y se
  escribe el valor crudo de HKCU\Environment, con el tipo original.

  Reglas:
  - Solo se tocan la entrada del PATH y la variable NATXAJO_HOME que este script anade. El resto del PATH
    se escribe tal cual, sin expandir ni reordenar.
  - NATXAJO_HOME se marca con NATXAJO_HOME_INSTALADOR cuando la crea este script. Una variable que ya
    existia con otro valor no se cambia, y al desinstalar solo se retira si sigue siendo la del script.
  - Si la escritura del PATH no se puede verificar, se restaura el valor anterior con su tipo.

  Compatible con Windows PowerShell 5.1 y PowerShell 7. Solo ASCII.

  Para las pruebas, todas las funciones aceptan una clave de registro (-Clave). Sin ella usan la clave del
  usuario actual. Las pruebas automatizadas pasan una clave desechable y nunca tocan el PATH real.
#>

$HomeVariable = 'NATXAJO_HOME'
$HomeMarca = 'NATXAJO_HOME_INSTALADOR'
$PathMarker = 'NATXAJO_PATH_AGREGADO'
$MaxUserPathLength = 32000

function Get-ClaveEntornoUsuario {
    param([bool]$Escritura = $false)
    $clave = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $Escritura)
    if (-not $clave) {
        throw 'no se puede abrir HKCU\Environment'
    }
    return $clave
}

function Get-ValorUsuarioCrudo {
    # Devuelve @{ Existe; Valor; Tipo } con el valor sin expandir y el tipo que tiene en el registro.
    param(
        [Microsoft.Win32.RegistryKey]$Clave = $null,
        [Parameter(Mandatory = $true)][string]$Nombre
    )
    $propia = $null
    if (-not $Clave) {
        $propia = Get-ClaveEntornoUsuario $false
        $Clave = $propia
    }
    try {
        if ($Clave.GetValueNames() -notcontains $Nombre) {
            return @{ Existe = $false; Valor = $null; Tipo = [Microsoft.Win32.RegistryValueKind]::ExpandString }
        }
        $valor = $Clave.GetValue(
            $Nombre, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
        )
        return @{ Existe = $true; Valor = [string]$valor; Tipo = $Clave.GetValueKind($Nombre) }
    }
    finally {
        if ($propia) { $propia.Close() }
    }
}

function Set-ValorUsuarioCrudo {
    # Valor $null borra la entrada. Con Tipo se conserva el tipo original del valor.
    param(
        [Microsoft.Win32.RegistryKey]$Clave = $null,
        [Parameter(Mandatory = $true)][string]$Nombre,
        $Valor = $null,
        [Microsoft.Win32.RegistryValueKind]$Tipo = [Microsoft.Win32.RegistryValueKind]::String
    )
    $propia = $null
    if (-not $Clave) {
        $propia = Get-ClaveEntornoUsuario $true
        $Clave = $propia
    }
    try {
        if ($null -eq $Valor) {
            $Clave.DeleteValue($Nombre, $false)
        }
        else {
            $Clave.SetValue($Nombre, [string]$Valor, $Tipo)
        }
    }
    finally {
        if ($propia) { $propia.Close() }
    }
}

function Test-PathEntry {
    # Compara sin distinguir mayusculas, sin comillas, sin la barra final y con las variables de
    # entorno expandidas: una entrada %APPDATA%\... equivale a su ruta real y no se duplica.
    # La expansion solo sirve para comparar; nunca se escribe el valor expandido.
    param([string]$Entrada, [string]$Carpeta)
    $a = [Environment]::ExpandEnvironmentVariables(([string]$Entrada).Trim().Trim('"')).TrimEnd('\')
    $b = [Environment]::ExpandEnvironmentVariables(([string]$Carpeta).Trim().Trim('"')).TrimEnd('\')
    return $a.Equals($b, [StringComparison]::OrdinalIgnoreCase)
}

function Set-PathUsuario {
    # Escribe el PATH del usuario con su tipo original y lo verifica. Si la verificacion falla, restaura
    # el valor anterior y lanza un error. Una cadena vacia borra la entrada.
    param(
        [Microsoft.Win32.RegistryKey]$Clave = $null,
        [string]$Nuevo
    )
    $propia = $null
    if (-not $Clave) {
        $propia = Get-ClaveEntornoUsuario $true
        $Clave = $propia
    }
    try {
        $texto = [string]$Nuevo
        if ($texto.Length -gt $MaxUserPathLength) {
            throw "el PATH del usuario superaria $MaxUserPathLength caracteres; no se modifica."
        }
        $previo = Get-ValorUsuarioCrudo -Clave $Clave -Nombre 'Path'
        $valorEscritura = $null
        if ($texto) { $valorEscritura = $texto }
        try {
            Set-ValorUsuarioCrudo -Clave $Clave -Nombre 'Path' -Valor $valorEscritura -Tipo $previo.Tipo
            $leido = Get-ValorUsuarioCrudo -Clave $Clave -Nombre 'Path'
            $coincide = if ($texto) { $leido.Existe -and ($leido.Valor -ceq $texto) } else { -not $leido.Existe }
            if (-not $coincide) {
                throw 'la verificacion del PATH no coincide con lo escrito'
            }
        }
        catch {
            $motivo = $_.Exception.Message
            if ($previo.Existe) {
                Set-ValorUsuarioCrudo -Clave $Clave -Nombre 'Path' -Valor $previo.Valor -Tipo $previo.Tipo
            }
            else {
                Set-ValorUsuarioCrudo -Clave $Clave -Nombre 'Path' -Valor $null
            }
            throw "no se pudo escribir el PATH del usuario; se ha restaurado el valor anterior ($motivo)"
        }
    }
    finally {
        if ($propia) { $propia.Close() }
    }
}

function Add-UserPathEntry {
    # Devuelve $true solo si la carpeta no estaba y se ha anadido al final, sin tocar el resto del valor.
    param(
        [Parameter(Mandatory = $true)][string]$Carpeta,
        [Microsoft.Win32.RegistryKey]$Clave = $null
    )
    $propia = $null
    if (-not $Clave) {
        $propia = Get-ClaveEntornoUsuario $true
        $Clave = $propia
    }
    try {
        $previo = Get-ValorUsuarioCrudo -Clave $Clave -Nombre 'Path'
        if ($previo.Valor) {
            foreach ($entrada in ($previo.Valor -split ';')) {
                if ($entrada -and (Test-PathEntry $entrada $Carpeta)) { return $false }
            }
            if ($previo.Valor.EndsWith(';')) {
                $nuevo = $previo.Valor + $Carpeta
            }
            else {
                $nuevo = $previo.Valor + ';' + $Carpeta
            }
        }
        else {
            $nuevo = $Carpeta
        }
        Set-PathUsuario -Clave $Clave -Nuevo $nuevo
        return $true
    }
    finally {
        if ($propia) { $propia.Close() }
    }
}

function Remove-UserPathEntry {
    # Quita solo las entradas que coinciden con la carpeta; el resto se conserva byte a byte.
    param(
        [Parameter(Mandatory = $true)][string]$Carpeta,
        [Microsoft.Win32.RegistryKey]$Clave = $null
    )
    $propia = $null
    if (-not $Clave) {
        $propia = Get-ClaveEntornoUsuario $true
        $Clave = $propia
    }
    try {
        $previo = Get-ValorUsuarioCrudo -Clave $Clave -Nombre 'Path'
        if (-not $previo.Existe -or -not $previo.Valor) { return $false }
        $partes = @($previo.Valor -split ';')
        $resto = @($partes | Where-Object { -not (Test-PathEntry $_ $Carpeta) })
        if ($resto.Count -eq $partes.Count) { return $false }
        Set-PathUsuario -Clave $Clave -Nuevo ($resto -join ';')
        return $true
    }
    finally {
        if ($propia) { $propia.Close() }
    }
}

function Set-UserHome {
    # Devuelve el estado: creada, actualizada, sin_cambios, ya_existia o conservada.
    # Solo se reemplaza un valor que este script creo (marcado con NATXAJO_HOME_INSTALADOR).
    param(
        [Parameter(Mandatory = $true)][string]$Carpeta,
        [Microsoft.Win32.RegistryKey]$Clave = $null
    )
    $propia = $null
    if (-not $Clave) {
        $propia = Get-ClaveEntornoUsuario $true
        $Clave = $propia
    }
    try {
        $actual = Get-ValorUsuarioCrudo -Clave $Clave -Nombre $HomeVariable
        $marca = Get-ValorUsuarioCrudo -Clave $Clave -Nombre $HomeMarca
        if (-not $actual.Existe -or [string]::IsNullOrEmpty($actual.Valor)) {
            # Primero la marca: si la segunda escritura falla, nunca queda una variable sin marca.
            Set-ValorUsuarioCrudo -Clave $Clave -Nombre $HomeMarca -Valor $Carpeta -Tipo String
            Set-ValorUsuarioCrudo -Clave $Clave -Nombre $HomeVariable -Valor $Carpeta -Tipo String
            return 'creada'
        }
        if ($marca.Existe -and ($actual.Valor -ceq $marca.Valor)) {
            if ($actual.Valor -ceq $Carpeta) { return 'sin_cambios' }
            Set-ValorUsuarioCrudo -Clave $Clave -Nombre $HomeVariable -Valor $Carpeta -Tipo String
            Set-ValorUsuarioCrudo -Clave $Clave -Nombre $HomeMarca -Valor $Carpeta -Tipo String
            return 'actualizada'
        }
        if ($actual.Valor -ieq $Carpeta) { return 'ya_existia' }
        return 'conservada'
    }
    finally {
        if ($propia) { $propia.Close() }
    }
}

function Remove-UserHome {
    # Devuelve el estado: retirada, modificada, ya_no_existia o no_creada.
    # Sin marca, la variable no se toca: no la creo este script.
    param([Microsoft.Win32.RegistryKey]$Clave = $null)
    $propia = $null
    if (-not $Clave) {
        $propia = Get-ClaveEntornoUsuario $true
        $Clave = $propia
    }
    try {
        $marca = Get-ValorUsuarioCrudo -Clave $Clave -Nombre $HomeMarca
        if (-not $marca.Existe) { return 'no_creada' }
        $actual = Get-ValorUsuarioCrudo -Clave $Clave -Nombre $HomeVariable
        if (-not $actual.Existe) {
            Set-ValorUsuarioCrudo -Clave $Clave -Nombre $HomeMarca -Valor $null
            return 'ya_no_existia'
        }
        if ($actual.Valor -ceq $marca.Valor) {
            # Primero la variable y luego la marca: si falla el borrado, la marca sigue y se puede reintentar.
            Set-ValorUsuarioCrudo -Clave $Clave -Nombre $HomeVariable -Valor $null
            Set-ValorUsuarioCrudo -Clave $Clave -Nombre $HomeMarca -Valor $null
            return 'retirada'
        }
        # El usuario cambio la variable: se conserva su valor y solo se quita la marca.
        Set-ValorUsuarioCrudo -Clave $Clave -Nombre $HomeMarca -Valor $null
        return 'modificada'
    }
    finally {
        if ($propia) { $propia.Close() }
    }
}
