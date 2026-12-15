<#
.SYNOPSIS
  Strategy generator for winws (zapret), anchored on "general (ALT11).bat".

.DESCRIPTION
  * Scans bin\ for tls_clienthello_*.bin and quic_initial_*.bin (nothing is hardcoded).
  * seqovl is always derived from the byte size of the chosen pattern .bin
    (+ optional SeqovlAdjust in -Extended mode).
  * Mutates only the TCP web slots (Discord media, Google, hostlist, ipset) and QUIC.
    Voice UDP, game TCP and game UDP profiles stay fixed as in ALT11.
  * Candidates are ordered by distance from ALT11, then by how often the value
    is used in the original presets (prior).
  * The winning strategy is saved to active_strategy.args (+ active_strategy.json),
    so the launcher does not need to parse .bat files.

  Placeholders used in the saved .args file (expanded at launch time):
    {BIN}  {LISTS}  {GF_TCP}  {GF_UDP}
#>
[CmdletBinding()]
param(
    [ValidateSet('Tcp', 'Quic')]
    [string]$Scope = 'Tcp',
    [ValidateRange(1, 3)]
    [int]$MaxDistance = 2,
    [int]$Limit = 60,
    [switch]$Extended,
    [string]$BaseFile,
    [switch]$List,
    [string]$Show,
    [string]$Export,
    [switch]$SelfTest,
    [switch]$ExpandActive
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------- paths
$script:ScriptDir = $PSScriptRoot
if (-not $script:ScriptDir) { $script:ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
if (Test-Path -LiteralPath (Join-Path $script:ScriptDir 'bin')) {
    $script:RootDir = $script:ScriptDir
} else {
    $script:RootDir = Split-Path -Parent $script:ScriptDir
}
$script:BinDir         = Join-Path $script:RootDir 'bin'
$script:ListsDir       = Join-Path $script:RootDir 'lists'
$script:UtilsDir       = Join-Path $script:RootDir 'utils'
$script:ActiveArgsFile = Join-Path $script:RootDir 'active_strategy.args'
$script:ActiveJsonFile = Join-Path $script:RootDir 'active_strategy.json'
$script:MaxSeqovl      = 1400

# ---------------------------------------------------------------- dictionary
$script:Families = [ordered]@{
    'fake+multisplit'    = @{ Desync = 'fake,multisplit';     Fake = $true;  Pos = $true;  Ovl = $true;  Fool = $true;  Reps = $true;  Hfs = $false; Fds = $false }
    'multisplit'         = @{ Desync = 'multisplit';          Fake = $false; Pos = $true;  Ovl = $true;  Fool = $false; Reps = $false; Hfs = $false; Fds = $false }
    'fake'               = @{ Desync = 'fake';                Fake = $true;  Pos = $false; Ovl = $false; Fool = $true;  Reps = $true;  Hfs = $false; Fds = $false }
    'fake+fakedsplit'    = @{ Desync = 'fake,fakedsplit';     Fake = $true;  Pos = $true;  Ovl = $false; Fool = $true;  Reps = $true;  Hfs = $false; Fds = $true  }
    'hostfakesplit'      = @{ Desync = 'hostfakesplit';       Fake = $false; Pos = $false; Ovl = $false; Fool = $true;  Reps = $true;  Hfs = $true;  Fds = $false }
    'fake+hostfakesplit' = @{ Desync = 'fake,hostfakesplit';  Fake = $true;  Pos = $false; Ovl = $false; Fool = $true;  Reps = $true;  Hfs = $true;  Fds = $false }
    'fake+multidisorder' = @{ Desync = 'fake,multidisorder';  Fake = $true;  Pos = $true;  Ovl = $false; Fool = $true;  Reps = $true;  Hfs = $false; Fds = $false }
    # -Extended only: supported by winws v72.9
    'fake+split2'        = @{ Desync = 'fake,split2';         Fake = $true;  Pos = $true;  Ovl = $false; Fool = $true;  Reps = $true;  Hfs = $false; Fds = $false }
    'fake+disorder2'     = @{ Desync = 'fake,disorder2';      Fake = $true;  Pos = $true;  Ovl = $false; Fool = $true;  Reps = $true;  Hfs = $false; Fds = $false }
    'fake+fakeddisorder' = @{ Desync = 'fake,fakeddisorder';  Fake = $true;  Pos = $true;  Ovl = $false; Fool = $true;  Reps = $true;  Hfs = $false; Fds = $false }
    'multidisorder'      = @{ Desync = 'multidisorder';       Fake = $false; Pos = $true;  Ovl = $false; Fool = $false; Reps = $false; Hfs = $false; Fds = $false }
}

$script:FamilyDefaults = @{
    'fake+multisplit'    = @{}
    'multisplit'         = @{ SplitPos = '1' }
    'fake'               = @{ Fooling = 'ts'; Repeats = 6 }
    'fake+fakedsplit'    = @{ SplitPos = '1'; Fooling = 'ts'; Repeats = 6 }
    'hostfakesplit'      = @{ Fooling = 'ts'; Repeats = 4; HfsMod = 'host=https://google.com' }
    'fake+hostfakesplit' = @{ Fooling = 'ts'; Repeats = 5; HfsMod = 'host=https://google.com,altorder=1'; FakeTls = 'builtin'; TlsMod = 'rnd,dupsid,sni=https://google.com' }
    'fake+multidisorder' = @{ SplitPos = '1,midsld'; Fooling = 'badseq'; Repeats = 11; FakeTls = 'auto'; TlsMod = 'rnd,dupsid,sni=https://google.com' }
    'fake+split2'        = @{ SplitPos = '1'; Fooling = 'ts'; Repeats = 6 }
    'fake+disorder2'     = @{ SplitPos = '1'; Fooling = 'ts'; Repeats = 6 }
    'fake+fakeddisorder' = @{ SplitPos = '1'; Fooling = 'ts'; Repeats = 6 }
    'multidisorder'      = @{ SplitPos = '1,midsld' }
}

$script:Prior = @{
    Family   = @{ 'fake+multisplit' = 23; 'fake' = 19; 'multisplit' = 15; 'fake+fakedsplit' = 8; 'hostfakesplit' = 8; 'fake+hostfakesplit' = 6; 'fake+multidisorder' = 4 }
    SplitPos = @{ '1' = 31; '2' = 4; '1,midsld' = 4; '2,sniext+1' = 3; 'sniext+1' = 2 }
    Fooling  = @{ 'ts' = 43; 'badseq' = 24; 'ts,md5sig' = 1 }
    Repeats  = @{ 6 = 27; 8 = 20; 4 = 6; 11 = 4; 5 = 2; 7 = 1 }
}

# ---------------------------------------------------------------- small helpers
function Format-Val {
    param($V)
    if ($null -eq $V) { return '-' }
    return [string]$V
}

function Test-SameValue {
    param($A, $B)
    if ($null -eq $A -or $null -eq $B) { return ($null -eq $A -and $null -eq $B) }
    return ("$A" -eq "$B")
}

function Copy-Dict {
    param($Dict)
    $n = [ordered]@{}
    foreach ($k in $Dict.Keys) { $n[$k] = $Dict[$k] }
    return ,$n
}

function ConvertTo-OrderedCopy {
    param($Obj)
    $h = [ordered]@{}
    foreach ($p in $Obj.PSObject.Properties) { $h[$p.Name] = $p.Value }
    return ,$h
}

# ---------------------------------------------------------------- payload inventory
function Get-PayloadInventory {
    param([string]$BinDir)
    if (-not (Test-Path -LiteralPath $BinDir)) { throw "bin folder not found: $BinDir" }
    $files = @{}
    foreach ($f in (Get-ChildItem -LiteralPath $BinDir -Filter '*.bin' -File)) {
        $files[$f.Name] = [int64]$f.Length
    }
    $names = @($files.Keys | Sort-Object)
    return [PSCustomObject]@{
        Files = $files
        Tls   = @($names | Where-Object { $_ -like 'tls_clienthello_*.bin' })
        Quic  = @($names | Where-Object { $_ -like 'quic_initial_*.bin' })
    }
}

function Select-Payload {
    param($Inv, [string[]]$Preferred, [string[]]$Pool, [string]$Role, $Warn)
    if ($Inv.Files.ContainsKey($Preferred[0])) { return $Preferred[0] }
    $pick = $null
    foreach ($p in $Preferred) {
        if ($p -and $Inv.Files.ContainsKey($p)) { $pick = $p; break }
    }
    if (-not $pick -and $Pool.Count -gt 0) { $pick = $Pool[0] }
    if ($pick) { [void]$Warn.Add("$Role : '$($Preferred[0])' not found in bin/, using '$pick' instead") }
    return $pick
}

# ---------------------------------------------------------------- baseline = ALT11
function Get-BaselineStrategy {
    param($Inv)
    $warn = New-Object System.Collections.Generic.List[string]
    if ($Inv.Tls.Count -eq 0)  { throw 'No tls_clienthello_*.bin files found in bin/' }
    if ($Inv.Quic.Count -eq 0) { throw 'No quic_initial_*.bin files found in bin/' }

    $google = Select-Payload -Inv $Inv -Preferred @('tls_clienthello_www_google_com.bin') -Pool $Inv.Tls -Role 'google role' -Warn $warn
    $web    = $google
    $quic   = Select-Payload -Inv $Inv -Preferred @('quic_initial_www_google_com.bin') -Pool $Inv.Quic -Role 'quic role' -Warn $warn

    $decoy = $null
    if ($Inv.Files.ContainsKey('stun2.bin')) { $decoy = 'stun2.bin' }
    elseif ($Inv.Files.ContainsKey('stun.bin')) {
        $decoy = 'stun.bin'
        [void]$warn.Add("decoy : 'stun2.bin' not found in bin/, using 'stun.bin' instead")
    }
    foreach ($n in @('ACTIVE_DISCORD_UDP.bin', 'ACTIVE_GAME_UDP.bin')) {
        if (-not $Inv.Files.ContainsKey($n)) { [void]$warn.Add("fixed slot payload missing: bin/$n") }
    }

    $core = [ordered]@{
        Family       = 'fake+multisplit'
        SplitPos     = '1'
        Seqovl       = $true
        SeqovlAdjust = 0
        Fooling      = 'ts'
        BadseqInc    = $null
        Repeats      = 8
        FakeTls      = 'payload'
        TlsMod       = $null
        Decoy        = $decoy
        HfsMod       = 'host=https://google.com'
        FdPattern    = '0x00'
        PayloadWeb   = $web
    }
    $quicSet = [ordered]@{ Payload = $quic; Repeats = 11 }
    $fixed = [ordered]@{
        GooglePayload = $google
        GameCore      = (Copy-Dict $core)
    }
    $s = New-StrategyObject -Fixed $fixed -Core $core -Quic $quicSet -Muts @() -Scope 'Base'
    $s.Id = 'ALT11'
    $s | Add-Member -NotePropertyName Warnings -NotePropertyValue @($warn.ToArray())
    return $s
}

# ---------------------------------------------------------------- strategy objects
function Get-StrategyKey {
    param($Core, $Quic)
    $f = $script:Families[$Core.Family]
    $p = New-Object System.Collections.Generic.List[string]
    [void]$p.Add([string]$Core.Family)
    if ($f.Pos) { [void]$p.Add("pos=$(Format-Val $Core.SplitPos)") }
    if ($f.Ovl) {
        [void]$p.Add("ovl=$($Core.Seqovl)")
        if ($Core.Seqovl -and [int]$Core.SeqovlAdjust -ne 0) { [void]$p.Add("adj=$($Core.SeqovlAdjust)") }
    }
    if ($f.Fool) {
        [void]$p.Add("foo=$(Format-Val $Core.Fooling)")
        if ($Core.Fooling -eq 'badseq') { [void]$p.Add("inc=$(Format-Val $Core.BadseqInc)") }
    }
    if ($f.Reps) { [void]$p.Add("rep=$($Core.Repeats)") }
    if ($f.Fake) {
        [void]$p.Add("ftls=$($Core.FakeTls)")
        [void]$p.Add("mod=$(Format-Val $Core.TlsMod)")
        if ($Core.FakeTls -eq 'payload') { [void]$p.Add("decoy=$(Format-Val $Core.Decoy)") }
    }
    if ($f.Hfs) { [void]$p.Add("hfs=$(Format-Val $Core.HfsMod)") }
    if ($f.Fds) { [void]$p.Add("fds=$(Format-Val $Core.FdPattern)") }
    if (($f.Ovl -and $Core.Seqovl) -or $f.Fake) { [void]$p.Add("web=$(Format-Val $Core.PayloadWeb)") }
    [void]$p.Add("quic=$(Format-Val $Quic.Payload)x$($Quic.Repeats)")
    return ($p -join '|')
}

function Get-CorePrior {
    param($Core)
    $f = $script:Families[$Core.Family]
    $p = [int]$script:Prior.Family[$Core.Family]
    if ($f.Pos)  { $p += [int]$script:Prior.SplitPos["$($Core.SplitPos)"] }
    if ($f.Fool) { $p += [int]$script:Prior.Fooling["$($Core.Fooling)"] }
    if ($f.Reps) { $p += [int]$script:Prior.Repeats[[int]$Core.Repeats] }
    return $p
}

function New-StrategyObject {
    param($Fixed, $Core, $Quic, $Muts, [string]$Scope)
    $key = Get-StrategyKey -Core $Core -Quic $Quic
    $name = $key.Replace('|', ' ').Replace('tls_clienthello_', '').Replace('quic_initial_', '').Replace('.bin', '')
    return [PSCustomObject]@{
        Id        = ''
        Name      = $name
        Scope     = $Scope
        Distance  = @($Muts).Count
        Mutations = @($Muts)
        Prior     = (Get-CorePrior -Core $Core)
        Key       = $key
        Core      = $Core
        Quic      = $Quic
        Fixed     = $Fixed
    }
}

function Test-CoreValid {
    param($Core, $Inv)
    $f = $script:Families[$Core.Family]
    if ($null -eq $f) { return $false }
    if ($f.Ovl -and $Core.Seqovl) {
        if (-not $Inv.Files.ContainsKey($Core.PayloadWeb)) { return $false }
        $size = $Inv.Files[$Core.PayloadWeb] + [int]$Core.SeqovlAdjust
        if ($size -lt 1 -or $size -gt $script:MaxSeqovl) { return $false }
    }
    if ($f.Fool -and -not $Core.Fooling) { return $false }
    return $true
}

# ---------------------------------------------------------------- axes and mutation
function Get-TcpAxes {
    param($Inv, [switch]$Extended)
    $fams = @('fake+multisplit', 'multisplit', 'fake', 'fake+fakedsplit', 'hostfakesplit', 'fake+hostfakesplit', 'fake+multidisorder')
    $fool = @('ts', 'badseq', 'ts,md5sig')
    $reps = @(4, 6, 8, 11)
    $adj  = @(0)
    if ($Extended) {
        $fams += @('fake+split2', 'fake+disorder2', 'fake+fakeddisorder', 'multidisorder')
        $fool += @('md5sig', 'badsum', 'datanoack')
        $reps += @(5, 10, 12, 14)
        $adj  += @(-2, -29)
    }
    $decoys = @($null)
    foreach ($d in @('stun2.bin', 'stun.bin')) {
        if ($Inv.Files.ContainsKey($d)) { $decoys += $d }
    }
    return @(
        @{ Name = 'Family';       Values = $fams },
        @{ Name = 'SplitPos';     Values = @('1', '2', 'sniext+1', '1,midsld', '2,sniext+1', 'midsld') },
        @{ Name = 'Seqovl';       Values = @($true, $false) },
        @{ Name = 'SeqovlAdjust'; Values = $adj },
        @{ Name = 'Fooling';      Values = $fool },
        @{ Name = 'BadseqInc';    Values = @($null, 2, 1000, 10000000) },
        @{ Name = 'Repeats';      Values = $reps },
        @{ Name = 'FakeTls';      Values = @('payload', 'builtin', 'auto') },
        @{ Name = 'TlsMod';       Values = @($null, 'none', 'rnd,dupsid,sni=https://google.com') },
        @{ Name = 'Decoy';        Values = $decoys },
        @{ Name = 'HfsMod';       Values = @('host=https://google.com', 'host=https://google.com,altorder=1', 'host=cloudflare.com') },
        @{ Name = 'PayloadWeb';   Values = @($Inv.Tls) }
    )
}

function Get-QuicAxes {
    param($Inv)
    return @(
        @{ Name = 'Payload'; Values = @($Inv.Quic) },
        @{ Name = 'Repeats'; Values = @(11, 6, 4, 8, 14) }
    )
}

function Set-CoreValue {
    param($Core, [string]$Name, $Value)
    $c = Copy-Dict $Core
    if ($Name -eq 'Family') {
        $d = $script:FamilyDefaults[[string]$Value]
        if ($null -ne $d) {
            foreach ($k in $d.Keys) { $c[$k] = $d[$k] }
        }
    }
    $c[$Name] = $Value
    return ,$c
}

# Depth-first enumeration of all mutations that change at most $Left axes (axes in index order).
function Add-Mutations {
    param($Axes, [int]$Start, $Core, $Muts, [int]$Left, $Out)
    for ($i = $Start; $i -lt $Axes.Count; $i++) {
        $ax = $Axes[$i]
        foreach ($v in $ax.Values) {
            $cur = $Core[$ax.Name]
            if (Test-SameValue -A $cur -B $v) { continue }
            $c = Set-CoreValue -Core $Core -Name $ax.Name -Value $v
            $m = @($Muts) + @("$($ax.Name)=$(Format-Val $v)")
            [void]$Out.Add([PSCustomObject]@{ Core = $c; Mutations = $m })
            if ($Left -gt 1) {
                Add-Mutations -Axes $Axes -Start ($i + 1) -Core $c -Muts $m -Left ($Left - 1) -Out $Out
            }
        }
    }
}

function Get-StrategyCandidates {
    param(
        $Context,
        $Base,
        [ValidateSet('Tcp', 'Quic')]
        [string]$Scope = 'Tcp',
        [int]$MaxDistance = 2,
        [int]$Limit = 60,
        [switch]$Extended
    )
    if (-not $Base) { $Base = $Context.Base }
    $inv = $Context.Inv
    $raw = New-Object System.Collections.Generic.List[object]
    $items = New-Object System.Collections.Generic.List[object]

    if ($Scope -eq 'Tcp') {
        $axes = Get-TcpAxes -Inv $inv -Extended:$Extended
        Add-Mutations -Axes $axes -Start 0 -Core $Base.Core -Muts @() -Left $MaxDistance -Out $raw
        foreach ($r in $raw) {
            if (-not (Test-CoreValid -Core $r.Core -Inv $inv)) { continue }
            [void]$items.Add((New-StrategyObject -Fixed $Base.Fixed -Core $r.Core -Quic $Base.Quic -Muts $r.Mutations -Scope 'Tcp'))
        }
        $prefix = 'T'
    } else {
        $axes = Get-QuicAxes -Inv $inv
        Add-Mutations -Axes $axes -Start 0 -Core $Base.Quic -Muts @() -Left ([Math]::Min($MaxDistance, 2)) -Out $raw
        foreach ($r in $raw) {
            [void]$items.Add((New-StrategyObject -Fixed $Base.Fixed -Core $Base.Core -Quic $r.Core -Muts $r.Mutations -Scope 'Quic'))
        }
        $prefix = 'Q'
    }

    $baseline = New-StrategyObject -Fixed $Base.Fixed -Core $Base.Core -Quic $Base.Quic -Muts @() -Scope $Scope
    $seen = @{}
    $seen[$baseline.Key] = $true
    $out = New-Object System.Collections.Generic.List[object]
    [void]$out.Add($baseline)

    $sorted = $items | Sort-Object `
        @{ Expression = { $_.Distance }; Ascending = $true }, `
        @{ Expression = { $_.Prior };    Descending = $true }, `
        @{ Expression = { $_.Key };      Ascending = $true }
    foreach ($s in $sorted) {
        if ($out.Count -ge $Limit) { break }
        if ($seen.ContainsKey($s.Key)) { continue }
        $seen[$s.Key] = $true
        [void]$out.Add($s)
    }

    $n = 0
    foreach ($s in $out) {
        $n++
        $s.Id = ('{0}{1:D3}' -f $prefix, $n)
    }
    return @($out.ToArray())
}

# ---------------------------------------------------------------- emitting winws arguments
function Get-SlotTlsMod {
    param($Mod, [bool]$GoogleSlot)
    if ($null -eq $Mod) { return $null }
    if ($GoogleSlot -and ([string]$Mod).StartsWith('rnd,dupsid,sni=')) { return 'rnd,dupsid,sni=www.google.com' }
    return [string]$Mod
}

function Get-SlotHfsMod {
    param($Mod, [bool]$GoogleSlot)
    if (-not $GoogleSlot) { return [string]$Mod }
    if (([string]$Mod).Contains('altorder=1')) { return 'host=www.google.com,altorder=1' }
    return 'host=www.google.com'
}

# Desync recipe of one TCP profile. Payload = pattern/fake file for this slot.
function Get-RecipeFlags {
    param($Core, $Inv, [string]$Payload, $Decoy, [bool]$GoogleSlot, [bool]$WithHttp)
    $f = $script:Families[$Core.Family]
    $o = New-Object System.Collections.Generic.List[string]
    [void]$o.Add("--dpi-desync=$($f.Desync)")

    $useOvl = ($f.Ovl -and $Core.Seqovl -and $Payload)
    if ($useOvl) {
        $size = $Inv.Files[$Payload] + [int]$Core.SeqovlAdjust
        [void]$o.Add("--dpi-desync-split-seqovl=$size")
    }
    if ($f.Pos) { [void]$o.Add("--dpi-desync-split-pos=$($Core.SplitPos)") }
    if ($f.Fool) {
        [void]$o.Add("--dpi-desync-fooling=$($Core.Fooling)")
        if ($Core.Fooling -eq 'badseq' -and $null -ne $Core.BadseqInc) {
            [void]$o.Add("--dpi-desync-badseq-increment=$($Core.BadseqInc)")
        }
    }
    if ($f.Reps) { [void]$o.Add("--dpi-desync-repeats=$($Core.Repeats)") }
    if ($useOvl) { [void]$o.Add("--dpi-desync-split-seqovl-pattern=`"{BIN}$Payload`"") }
    if ($f.Fds)  { [void]$o.Add("--dpi-desync-fakedsplit-pattern=$($Core.FdPattern)") }
    if ($f.Hfs)  { [void]$o.Add("--dpi-desync-hostfakesplit-mod=$(Get-SlotHfsMod -Mod $Core.HfsMod -GoogleSlot $GoogleSlot)") }
    if ($f.Fake) {
        $mod = Get-SlotTlsMod -Mod $Core.TlsMod -GoogleSlot $GoogleSlot
        if ($null -ne $mod) { [void]$o.Add("--dpi-desync-fake-tls-mod=$mod") }
        switch ($Core.FakeTls) {
            'payload' {
                if ((-not $GoogleSlot) -and $Decoy) { [void]$o.Add("--dpi-desync-fake-tls=`"{BIN}$Decoy`"") }
                if ($Payload) { [void]$o.Add("--dpi-desync-fake-tls=`"{BIN}$Payload`"") }
            }
            'auto' {
                [void]$o.Add('--dpi-desync-fake-tls=0x00000000')
                [void]$o.Add('--dpi-desync-fake-tls=!')
            }
            default { }
        }
        if ($WithHttp -and $Payload) { [void]$o.Add("--dpi-desync-fake-http=`"{BIN}$Payload`"") }
    }
    return @($o.ToArray())
}

# Returns the 9 winws profiles in ALT11 order (without "--new"), with {BIN} {LISTS} {GF_TCP} {GF_UDP} placeholders.
function ConvertTo-WinwsProfiles {
    param($Strategy, $Inv)
    $core = $Strategy.Core
    $q    = $Strategy.Quic
    $fx   = $Strategy.Fixed
    $gc   = $fx.GameCore

    $hostGeneral = '--hostlist="{LISTS}list-general.txt" --hostlist="{LISTS}list-general-user.txt" --hostlist-exclude="{LISTS}list-exclude.txt" --hostlist-exclude="{LISTS}list-exclude-user.txt" --ipset-exclude="{LISTS}ipset-exclude.txt" --ipset-exclude="{LISTS}ipset-exclude-user.txt"'
    $exclAll     = '--hostlist-exclude="{LISTS}list-exclude.txt" --hostlist-exclude="{LISTS}list-exclude-user.txt" --ipset-exclude="{LISTS}ipset-exclude.txt" --ipset-exclude="{LISTS}ipset-exclude-user.txt"'
    $exclIp      = '--ipset-exclude="{LISTS}ipset-exclude.txt" --ipset-exclude="{LISTS}ipset-exclude-user.txt"'
    $ipsetAll    = '--ipset="{LISTS}ipset-all.txt"'

    $quicFlags = "--dpi-desync=fake --dpi-desync-repeats=$($q.Repeats) --dpi-desync-fake-quic=`"{BIN}$($q.Payload)`""

    $webRecipe    = (Get-RecipeFlags -Core $core -Inv $Inv -Payload $core.PayloadWeb -Decoy $core.Decoy -GoogleSlot $false -WithHttp $true) -join ' '
    $googleRecipe = (Get-RecipeFlags -Core $core -Inv $Inv -Payload $fx.GooglePayload -Decoy $null -GoogleSlot $true -WithHttp $false) -join ' '

    # fixed game TCP slot: baseline (ALT11) recipe + any-protocol/cutoff/fake-unknown
    $gameFlags = New-Object System.Collections.Generic.List[string]
    foreach ($x in (Get-RecipeFlags -Core $gc -Inv $Inv -Payload $gc.PayloadWeb -Decoy $gc.Decoy -GoogleSlot $false -WithHttp $true)) { [void]$gameFlags.Add($x) }
    [void]$gameFlags.Add('--dpi-desync-any-protocol=1')
    [void]$gameFlags.Add('--dpi-desync-cutoff=n4')
    if ($gc.Decoy) { [void]$gameFlags.Add("--dpi-desync-fake-unknown=`"{BIN}$($gc.Decoy)`"") }
    [void]$gameFlags.Add("--dpi-desync-fake-unknown=`"{BIN}$($gc.PayloadWeb)`"")

    $p = New-Object System.Collections.Generic.List[string]
    [void]$p.Add('--wf-tcp=80,443,2053,2083,2087,2096,8443,{GF_TCP} --wf-udp=443,19294-19344,50000-50100,{GF_UDP} --filter-udp=443 ' + $hostGeneral + ' ' + $quicFlags)
    [void]$p.Add('--filter-udp=19294-19344,50000-50100 --filter-l7=discord,stun --dpi-desync=fake --dpi-desync-fake-discord="{BIN}ACTIVE_DISCORD_UDP.bin" --dpi-desync-fake-stun="{BIN}ACTIVE_DISCORD_UDP.bin" --dpi-desync-repeats=6')
    [void]$p.Add('--filter-tcp=2053,2083,2087,2096,8443 --hostlist-domains=discord.media ' + $googleRecipe)
    [void]$p.Add('--filter-tcp=443 --hostlist="{LISTS}list-google.txt" --ip-id=zero ' + $googleRecipe)
    [void]$p.Add('--filter-tcp=80,443 ' + $hostGeneral + ' ' + $webRecipe)
    [void]$p.Add('--filter-udp=443 ' + $ipsetAll + ' ' + $exclAll + ' ' + $quicFlags)
    [void]$p.Add('--filter-tcp=80,443,8443 ' + $ipsetAll + ' ' + $exclAll + ' ' + $webRecipe)
    [void]$p.Add('--filter-tcp={GF_TCP} ' + $ipsetAll + ' ' + $exclIp + ' ' + ($gameFlags -join ' '))
    [void]$p.Add('--filter-udp={GF_UDP} ' + $ipsetAll + ' ' + $exclIp + ' --dpi-desync=fake --dpi-desync-repeats=10 --dpi-desync-any-protocol=1 --dpi-desync-fake-unknown-udp="{BIN}ACTIVE_GAME_UDP.bin" --dpi-desync-cutoff=n4')
    return @($p.ToArray())
}

# ---------------------------------------------------------------- game filter (mirrors service.bat :game_switch_status)
function Test-GfRange {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    foreach ($item in (($Value -replace '\s', '') -split ',')) {
        if ($item -notmatch '^[1-9][0-9]{0,4}(-[1-9][0-9]{0,4})?$') { return $false }
        $parts = $item -split '-'
        $s = [int]$parts[0]
        $e = [int]$parts[$parts.Count - 1]
        if ($s -gt 65535 -or $e -gt 65535 -or $s -gt $e) { return $false }
    }
    return $true
}

function Get-GameFilter {
    $res = [ordered]@{ Tcp = '12'; Udp = '12' }
    $file = Join-Path $script:UtilsDir 'game_filter.enabled'
    if (-not (Test-Path -LiteralPath $file)) { return $res }
    $mode = 'disabled'
    $tcpCand = ''
    $udpCand = ''
    foreach ($line in [IO.File]::ReadAllLines($file)) {
        $kv = $line -split '=', 2
        $k = $kv[0].Trim().ToLower()
        $v = ''
        if ($kv.Count -gt 1) { $v = $kv[1].Trim() }
        switch ($k) {
            'mode' { $mode = $v }
            'all'  { $mode = 'all' }
            'udp'  { if ($v -eq '') { $mode = 'udp' } else { $udpCand = $v } }
            'tcp'  { if ($v -eq '') { $mode = 'tcp' } else { $tcpCand = $v } }
        }
    }
    $tcpRange = '1024-65535'
    $udpRange = '1024-65535'
    if (Test-GfRange $tcpCand) { $tcpRange = ($tcpCand -replace '\s', '') }
    if (Test-GfRange $udpCand) { $udpRange = ($udpCand -replace '\s', '') }
    switch ($mode.ToLower()) {
        'all' { $res['Tcp'] = $tcpRange; $res['Udp'] = $udpRange }
        'tcp' { $res['Tcp'] = $tcpRange }
        'udp' { $res['Udp'] = $udpRange }
    }
    return $res
}

function Expand-StrategyProfiles {
    param([string[]]$Profiles, [string]$GameFilterTcp = '12', [string]$GameFilterUdp = '12')
    $bin   = $script:BinDir.TrimEnd('\') + '\'
    $lists = $script:ListsDir.TrimEnd('\') + '\'
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($x in $Profiles) {
        [void]$out.Add($x.Replace('{BIN}', $bin).Replace('{LISTS}', $lists).Replace('{GF_TCP}', $GameFilterTcp).Replace('{GF_UDP}', $GameFilterUdp))
    }
    return @($out.ToArray())
}

# Full winws command line (arguments only) for one strategy, ready for Start-Process -ArgumentList.
function Get-StrategyArgumentString {
    param($Context, $Strategy)
    $gf = Get-GameFilter
    $profiles = ConvertTo-WinwsProfiles -Strategy $Strategy -Inv $Context.Inv
    $expanded = Expand-StrategyProfiles -Profiles $profiles -GameFilterTcp $gf.Tcp -GameFilterUdp $gf.Udp
    return ($expanded -join ' --new ')
}

# ---------------------------------------------------------------- persistence
function Save-ActiveStrategy {
    param($Context, $Strategy, [hashtable]$Result = @{})
    $profiles = ConvertTo-WinwsProfiles -Strategy $Strategy -Inv $Context.Inv
    $lines = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $profiles.Count; $i++) {
        if ($i -lt ($profiles.Count - 1)) { [void]$lines.Add($profiles[$i] + ' --new') } else { [void]$lines.Add($profiles[$i]) }
    }
    $enc = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($script:ActiveArgsFile, (($lines.ToArray() -join "`r`n") + "`r`n"), $enc)

    $doc = [ordered]@{
        Schema       = 1
        SavedUtc     = (Get-Date).ToUniversalTime().ToString('o')
        Id           = $Strategy.Id
        Name         = $Strategy.Name
        Mutations    = @($Strategy.Mutations)
        ArgsFile     = 'active_strategy.args'
        Placeholders = '{BIN} {LISTS} {GF_TCP} {GF_UDP}; one profile per line, lines are joined with a space'
        Result       = $Result
        Strategy     = [ordered]@{ Core = $Strategy.Core; Quic = $Strategy.Quic; Fixed = $Strategy.Fixed }
    }
    [IO.File]::WriteAllText($script:ActiveJsonFile, ($doc | ConvertTo-Json -Depth 8), $enc)
}

function Import-StrategyFile {
    param($Context, [string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw "Strategy file not found: $Path" }
    $j = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    if (-not $j.Strategy) { throw "Not a strategy file: $Path" }
    $core = ConvertTo-OrderedCopy $j.Strategy.Core
    $quic = ConvertTo-OrderedCopy $j.Strategy.Quic
    $base = $Context.Base
    foreach ($k in $base.Core.Keys) { if (-not $core.Contains($k)) { $core[$k] = $base.Core[$k] } }
    foreach ($k in $base.Quic.Keys) { if (-not $quic.Contains($k)) { $quic[$k] = $base.Quic[$k] } }
    if (-not $script:Families.Contains([string]$core.Family)) { throw "Unknown family in strategy file: $($core.Family)" }
    if (-not $Context.Inv.Files.ContainsKey([string]$core['PayloadWeb'])) { $core['PayloadWeb'] = $base.Core['PayloadWeb'] }
    if (-not $Context.Inv.Files.ContainsKey([string]$quic['Payload']))    { $quic['Payload'] = $base.Quic['Payload'] }
    if ($core['Decoy'] -and -not $Context.Inv.Files.ContainsKey([string]$core['Decoy'])) { $core['Decoy'] = $base.Core['Decoy'] }
    $s = New-StrategyObject -Fixed $base.Fixed -Core $core -Quic $quic -Muts @() -Scope 'Base'
    $s.Id = 'BASE'
    return $s
}

# ---------------------------------------------------------------- context
function New-GeneratorContext {
    $inv  = Get-PayloadInventory -BinDir $script:BinDir
    $base = Get-BaselineStrategy -Inv $inv
    return [PSCustomObject]@{ Inv = $inv; Base = $base; Warnings = @($base.Warnings) }
}

# ---------------------------------------------------------------- self-test: baseline must equal general (ALT11).bat
function ConvertTo-FlagMap {
    param([string]$Text)
    $map = @{}
    $count = @{}
    foreach ($m in [regex]::Matches($Text, '--[\w-]+(?:=(?:"[^"]*"|\S+))?')) {
        $t = $m.Value
        $eq = $t.IndexOf('=')
        if ($eq -ge 0) { $name = $t.Substring(0, $eq); $val = $t.Substring($eq + 1) } else { $name = $t; $val = '' }
        $n = 0
        if ($count.ContainsKey($name)) { $n = $count[$name] }
        $count[$name] = $n + 1
        $map["$name#$n"] = $val
    }
    return ,$map
}

function Invoke-GeneratorSelfTest {
    param($Context)
    $batPath = Join-Path $script:RootDir 'general (ALT11).bat'
    if (-not (Test-Path -LiteralPath $batPath)) { Write-Host '[SKIP] general (ALT11).bat not found next to bin/' -ForegroundColor Yellow; return }
    $raw = ([IO.File]::ReadAllText($batPath)) -replace "`r", ''
    $idx = $raw.IndexOf('winws.exe"')
    if ($idx -lt 0) { Write-Host '[FAIL] winws.exe call not found in ALT11.bat' -ForegroundColor Red; return }
    $tail = $raw.Substring($idx + 'winws.exe"'.Length)
    $tail = $tail -replace '\^\s*\n', ' '
    $tail = $tail.Replace('%BIN%', '{BIN}').Replace('%LISTS%', '{LISTS}').Replace('%GameFilterTCP%', '{GF_TCP}').Replace('%GameFilterUDP%', '{GF_UDP}')
    $expected = @($tail -split '--new' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $got = ConvertTo-WinwsProfiles -Strategy $Context.Base -Inv $Context.Inv

    foreach ($w in $Context.Warnings) { Write-Host "[WARN] $w" -ForegroundColor Yellow }
    if ($expected.Count -ne $got.Count) {
        Write-Host "[FAIL] profile count: ALT11.bat=$($expected.Count) generated=$($got.Count)" -ForegroundColor Red
        return
    }
    $bad = 0
    for ($i = 0; $i -lt $expected.Count; $i++) {
        $e = ConvertTo-FlagMap -Text $expected[$i]
        $g = ConvertTo-FlagMap -Text $got[$i]
        $keys = @($e.Keys) + @($g.Keys) | Sort-Object -Unique
        foreach ($k in $keys) {
            $ev = $null; $gv = $null
            if ($e.ContainsKey($k)) { $ev = $e[$k] }
            if ($g.ContainsKey($k)) { $gv = $g[$k] }
            if ($ev -ne $gv) {
                $bad++
                Write-Host ("[DIFF] profile {0}  {1}`n         ALT11.bat : {2}`n         generated : {3}" -f ($i + 1), $k, (Format-Val $ev), (Format-Val $gv)) -ForegroundColor Red
            }
        }
    }
    if ($bad -eq 0) { Write-Host '[OK] baseline matches general (ALT11).bat in all 9 profiles' -ForegroundColor Green }
    else { Write-Host "[INFO] $bad difference(s). Payload substitutions listed in [WARN] are expected." -ForegroundColor Yellow }
}

# ---------------------------------------------------------------- CLI
function Invoke-GeneratorMain {
    if ($ExpandActive) {
        if (-not (Test-Path -LiteralPath $script:ActiveArgsFile)) {
            [Console]::Error.WriteLine('active_strategy.args not found')
            exit 1
        }
        $gf = Get-GameFilter
        $lines = @([IO.File]::ReadAllLines($script:ActiveArgsFile) | Where-Object { $_.Trim() -ne '' })
        foreach ($l in (Expand-StrategyProfiles -Profiles $lines -GameFilterTcp $gf.Tcp -GameFilterUdp $gf.Udp)) { Write-Output $l }
        return
    }

    $ctx = New-GeneratorContext
    if ($SelfTest) { Invoke-GeneratorSelfTest -Context $ctx; return }

    $base = $ctx.Base
    if ($BaseFile) { $base = Import-StrategyFile -Context $ctx -Path $BaseFile }

    $effLimit = $Limit
    if ($Show) { $effLimit = 5000 }
    $cands = Get-StrategyCandidates -Context $ctx -Base $base -Scope $Scope -MaxDistance $MaxDistance -Limit $effLimit -Extended:$Extended

    if ($Export) {
        $rows = foreach ($s in $cands) {
            [ordered]@{
                Id = $s.Id; Name = $s.Name; Distance = $s.Distance; Mutations = @($s.Mutations)
                Core = $s.Core; Quic = $s.Quic
                Profiles = @(ConvertTo-WinwsProfiles -Strategy $s -Inv $ctx.Inv)
            }
        }
        $enc = New-Object System.Text.UTF8Encoding($false)
        [IO.File]::WriteAllText($Export, (ConvertTo-Json -InputObject @($rows) -Depth 8), $enc)
        Write-Host "Exported $($cands.Count) strategies to $Export"
        return
    }

    if ($Show) {
        $hit = $cands | Where-Object { $_.Id -eq $Show } | Select-Object -First 1
        if (-not $hit) { Write-Host "Strategy '$Show' not found (scope=$Scope, max distance=$MaxDistance)" -ForegroundColor Red; return }
        Write-Host "$($hit.Id)  $($hit.Name)" -ForegroundColor Cyan
        Write-Host "mutations: $(@($hit.Mutations) -join ', ')" -ForegroundColor DarkGray
        Write-Host ''
        Write-Host (Get-StrategyArgumentString -Context $ctx -Strategy $hit)
        return
    }

    foreach ($w in $ctx.Warnings) { Write-Host "[WARN] $w" -ForegroundColor Yellow }
    Write-Host ("bin: {0} tls_clienthello_*, {1} quic_initial_* | scope={2} max distance={3} -> {4} candidates" -f $ctx.Inv.Tls.Count, $ctx.Inv.Quic.Count, $Scope, $MaxDistance, $cands.Count) -ForegroundColor Cyan
    foreach ($s in $cands) {
        Write-Host ("{0,-6} d={1}  {2}" -f $s.Id, $s.Distance, $s.Name)
    }
}

# Dot-sourcing (". .\generate_strategies.ps1") only defines the functions.
if ($MyInvocation.InvocationName -ne '.') { Invoke-GeneratorMain }
