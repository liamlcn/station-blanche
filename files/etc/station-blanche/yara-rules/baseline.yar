/*
 * Station Blanche — règles YARA de base.
 * Ajouter d'autres fichiers .yar dans ce dossier pour étendre la couverture.
 * Recharge automatique au prochain scan (pas de daemon à redémarrer).
 */

rule EICAR_Test_File
{
    meta:
        description = "EICAR antivirus test file"
        category = "test"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule Suspicious_PowerShell_Dropper
{
    meta:
        description = "PowerShell with DownloadString + IEX (common dropper pattern)"
        category = "suspicious"
    strings:
        $dl1 = "DownloadString" nocase
        $dl2 = "DownloadFile" nocase
        $dl3 = "Invoke-WebRequest" nocase
        $exec1 = "Invoke-Expression" nocase
        $exec2 = "IEX " nocase
        $exec3 = "iex(" nocase
        $hidden = "-WindowStyle Hidden" nocase
        $enc = "FromBase64String" nocase
    condition:
        any of ($dl*) and (any of ($exec*) or $hidden or $enc)
}

rule Suspicious_VBA_AutoExec
{
    meta:
        description = "VBA macro with auto-execution + shell command"
        category = "suspicious"
    strings:
        $auto1 = "AutoOpen" nocase
        $auto2 = "AutoExec" nocase
        $auto3 = "Document_Open" nocase
        $auto4 = "Workbook_Open" nocase
        $shell1 = "Shell" nocase
        $shell2 = "WScript.Shell" nocase
        $shell3 = "CreateObject" nocase
    condition:
        any of ($auto*) and any of ($shell*)
}

rule Suspicious_Base64_PE
{
    meta:
        description = "Base64-encoded MZ/PE header (executable hidden in text)"
        category = "suspicious"
    strings:
        $mz1 = "TVqQAAMAAAAEAAAA"
        $mz2 = "TVpQAAIAAAAEAA8A"
        $mz3 = "TVroAQAAAAAAAAAA"
        $mz4 = "TVqAAAEAAAAEABAAAA"
    condition:
        any of them
}

rule Suspicious_LNK_With_Command
{
    meta:
        description = "Windows LNK file embedding a command-line payload"
        category = "suspicious"
    strings:
        $hdr = { 4C 00 00 00 01 14 02 00 }
        $c1 = "cmd.exe" nocase
        $c2 = "powershell" nocase
        $c3 = "wscript" nocase
        $c4 = "cscript" nocase
        $c5 = "mshta" nocase
        $c6 = "rundll32" nocase
        $c7 = "regsvr32" nocase
    condition:
        $hdr at 0 and any of ($c*)
}

rule Autorun_Inf_With_Open
{
    meta:
        description = "Legacy autorun.inf with auto-open directive"
        category = "suspicious"
    strings:
        $hdr = "[autorun]" nocase
        $open = "open=" nocase
        $shell = "shellexecute=" nocase
    condition:
        $hdr and ($open or $shell)
}
