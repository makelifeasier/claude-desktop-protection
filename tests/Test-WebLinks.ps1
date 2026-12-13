param([Parameter(Mandatory)][string]$Directory)
$root = Split-Path -Parent $PSScriptRoot
$ErrorActionPreference = 'Stop'
$assembly = [Reflection.Assembly]::LoadFile((Join-Path $Directory 'ClaudeWebLinks.exe'))
$type = $assembly.GetType('ClaudeWebLinks', $true)
$resolve = $type.GetMethod('Resolve', [Reflection.BindingFlags]'Static, NonPublic')
$cases = [Collections.Generic.List[object]]::new()
function Add-Case([string]$Name, [string]$Address, [string]$Browser, [string]$ExpectedUrl = '') {
    $cases.Add([pscustomobject]@{ Name = $Name; Address = $Address; Browser = $Browser; ExpectedUrl = $ExpectedUrl })
}
$domains = $type.GetMethod('GuardedDomains', [Reflection.BindingFlags]'Static, NonPublic').Invoke($null,@())
. (Join-Path $root 'src\Common.ps1')
if ($domains.Count -ne 11 -or (Compare-Object $domains $GuardedBrowserHosts)) { throw 'Inconsistent protected hosts.' }
Add-Case 'invalid authority' 'https://@claude.ai/' Rejected
Add-Case 'escaped DNS segment' 'https://%63laude.ai/' Rejected
Add-Case 'non-default TLS port' 'https://claude.ai:8080/' Rejected
Add-Case 'misleading suffix' 'https://ant.dev.example.org/path' Edge
Add-Case 'escaped query' 'https://auth.claude.ai/link?test=a%2Fb%2Bc%3D' GuardedFirefox

foreach ($domain in $domains) {
    Add-Case "$domain exact" "https://$domain/test" GuardedFirefox
    Add-Case "$domain child" "https://test.$domain/test" GuardedFirefox
}
Add-Case 'TLS upgrade with query and fragment' 'http://claude.ai/path-a?source=test#tab' GuardedFirefox 'https://claude.ai/path-a?source=test#tab'
Add-Case 'case and root dot' 'https://CLAUDE.AI./about' GuardedFirefox 'https://claude.ai/about'
Add-Case 'Unicode DNS dot' ('https://claude' + [char]0x3002 + 'ai/') GuardedFirefox 'https://claude.ai/'
Add-Case 'encoded callback parameters' 'https://claude.ai/oauth?state=a%2Fb%2Bc%3D&next=%2Fsettings' GuardedFirefox 'https://claude.ai/oauth?state=a%2Fb%2Bc%3D&next=%2Fsettings'
Add-Case 'ordinary HTTPS remains exact' 'https://example.com/Help?x=1#topic' Edge 'https://example.com/Help?x=1#topic'
Add-Case 'ordinary HTTP remains exact' 'http://example.com/Help?x=1#topic' Edge 'http://example.com/Help?x=1#topic'
Add-Case 'other AI' 'https://chatgpt.com/' Edge
Add-Case 'similar hostname' 'https://notclaude.ai/' Edge
Add-Case 'attached external hostname' 'https://claude.ai.example.com/' Edge
Add-Case 'URL only in query' 'https://example.com/?after=https://claude.ai/' Edge
Add-Case 'credential URL' 'https://user@claude.ai/' Rejected
Add-Case 'different protocol' 'claude://callback' Rejected
Add-Case 'non-default HTTP port' 'http://claude.ai:8080/' Rejected
Add-Case 'literal backslash' 'https://claude.ai/\folder' Rejected
Add-Case 'literal quote' 'https://claude.ai/"hello' Rejected
Add-Case 'literal newline' ('https://claude.ai/' + [char]10 + 'hello') Rejected

$results = foreach ($case in $cases) {
    $actualUrl = ''
    try {
        $destination = $resolve.Invoke($null, @($case.Address))
        $browser = $destination.Browser.ToString()
        $actualUrl = $destination.Url
    }
    catch {
        if ($_.Exception.InnerException -isnot [ArgumentException]) { throw }
        $browser = 'Rejected'
    }
    [pscustomobject]@{
        Test = $case.Name
        Target = $browser
        Passed = $browser -ceq $case.Browser -and (!$case.ExpectedUrl -or $case.ExpectedUrl -ceq $actualUrl)
    }
}
$failed = @($results | Where-Object { !$_.Passed })
[pscustomobject]@{
    Tests = $results.Count
    Failed = $failed.Count
    Scope = 'URL classification only; no browser process or system association changed'
    Results = @($results)
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $Directory 'web-links-verification.json') -Encoding UTF8
if ($failed.Count) {
    $failed | Format-Table
    throw "Unexpected browser routing."
}
"PASS $($results.Count) WebLinks cases and domain consistency"
