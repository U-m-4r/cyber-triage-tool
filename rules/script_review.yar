/* Original, narrow byte-pattern review indicators. Not malware family signatures.
   Content is never executed. Co-occurrence does not establish malicious intent.
   Tests: tests/test_yara_review_rules.py. Both rules cap scanning scope at 1 MiB. */
rule PowerShell_Download_And_Expression_Execution
{
    meta:
        description = "PowerShell content combines a download primitive and expression execution; inspect context"
        severity = "medium"
        purpose = "investigation_review"
        evidence_scope = "file or container bytes; no event/process attribution"
        demonstration = false
    strings:
        $host1 = "powershell" ascii wide nocase
        $host2 = "pwsh" ascii wide nocase
        $download1 = "DownloadString(" ascii wide nocase
        $download2 = "Invoke-WebRequest" ascii wide nocase
        $execute1 = "Invoke-Expression" ascii wide nocase
        $execute2 = "iex (" ascii wide nocase
    condition:
        filesize <= 1048576 and any of ($host*) and any of ($download*) and any of ($execute*)
}

rule PHP_Direct_Request_Command_Execution
{
    meta:
        description = "PHP content directly passes request input to an OS command function; inspect context"
        severity = "medium"
        purpose = "investigation_review"
        evidence_scope = "file or container bytes; no proof of server-side execution"
        demonstration = false
    strings:
        $php = "<?php" ascii
        $direct = /(system|shell_exec|passthru|exec)[ \t\r\n]*\([ \t\r\n]*\$_(GET|POST|REQUEST)[ \t\r\n]*\[/
    condition:
        filesize <= 1048576 and $php and $direct
}
