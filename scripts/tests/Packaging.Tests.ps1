<#
.SYNOPSIS
    Static regression tests for the HF Drive packaging surface (no packaging,
    signing, installation or certificate actions are performed).

.DESCRIPTION
    Dot-source and run:
        pwsh -NoProfile -File scripts/tests/Packaging.Tests.ps1
    Exits nonzero by throwing on the first failure. Validates:
      - packaging/AppxManifest.xml well-formedness and the full fixed contract
        (identities, application IDs, alias, disabled startup task, fine-grained
        state virtualization exclusion, exact min/max OS declarations,
        capabilities, ignorable namespaces);
      - every manifest-referenced asset exists in packaging/assets/;
      - PowerShell scripts parse cleanly;
      - certificate create/trust actions exist only in their dedicated,
        explicit scripts;
      - strict version/identity helper behavior.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = $PSScriptRoot | Split-Path -Parent | Split-Path -Parent
. (Join-Path $repoRoot 'packaging\Packaging.Common.ps1')

$failures = 0
function Assert-HfDrive([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        $script:failures++
        throw "FAILED: $Message"
    }
}

# ---- Manifest contract ----------------------------------------------------
$manifestPath = Join-Path $repoRoot 'packaging\AppxManifest.xml'
[xml]$manifest = Get-Content -LiteralPath $manifestPath -Raw

$identity = @(Get-HfDriveManifestNodes -Manifest $manifest -XPath '/f:Package/f:Identity')[0]
Assert-HfDrive ($identity.GetAttribute('Name') -eq (Get-HfDrivePackageName)) "Identity Name must be '$(Get-HfDrivePackageName)'."
Assert-HfDrive ($identity.GetAttribute('Publisher') -eq '{{HFDRIVE_PACKAGE_PUBLISHER}}') 'Identity Publisher must be the publisher template token.'
Assert-HfDrive ($identity.GetAttribute('Version') -eq '{{HFDRIVE_PACKAGE_VERSION}}') 'Identity Version must be the version template token.'
Assert-HfDrive ($identity.GetAttribute('ProcessorArchitecture') -eq 'x64') 'Identity must be x64.'

$tdf = @(Get-HfDriveManifestNodes -Manifest $manifest -XPath '/f:Package/f:Dependencies/f:TargetDeviceFamily')[0]
Assert-HfDrive ($tdf.GetAttribute('MinVersion') -eq '10.0.22621.0') 'TargetDeviceFamily MinVersion must be 10.0.22621.0.'
Assert-HfDrive ($tdf.GetAttribute('MaxVersionTested') -eq '10.0.26100.0') 'TargetDeviceFamily MaxVersionTested must be 10.0.26100.0.'

$appNodes = Get-HfDriveManifestNodes -Manifest $manifest -XPath '/f:Package/f:Applications/f:Application'
$appIds = @($appNodes | ForEach-Object { $_.GetAttribute('Id') })
foreach ($id in Get-HfDriveApplicationIds) {
    Assert-HfDrive ($appIds -contains $id) "Application Id '$id' must be declared."
}

$alias = Get-HfDriveManifestNodes -Manifest $manifest `
    -XPath "/f:Package/f:Applications/f:Application[@Id='Cli']/f:Extensions/uap5:Extension/uap5:AppExecutionAlias/uap5:ExecutionAlias"
Assert-HfDrive (@($alias | Where-Object { $_.GetAttribute('Alias') -eq (Get-HfDriveAppAliasName) }).Count -eq 1) `
    "Cli must declare exactly one '$(Get-HfDriveAppAliasName)' execution alias."

$startup = Get-HfDriveManifestNodes -Manifest $manifest `
    -XPath "/f:Package/f:Applications/f:Application[@Id='Provider']/f:Extensions/uap5:Extension/uap5:StartupTask"
Assert-HfDrive (@($startup).Count -eq 1) 'Provider must declare exactly one startup task.'
Assert-HfDrive (@($startup)[0].GetAttribute('TaskId') -eq (Get-HfDriveStartupTaskId)) "Startup task id must be '$(Get-HfDriveStartupTaskId)'."
Assert-HfDrive (@($startup)[0].GetAttribute('Enabled') -eq 'false') 'Startup task must be disabled by default.'

$hidden = Get-HfDriveManifestNodes -Manifest $manifest `
    -XPath "/f:Package/f:Applications/f:Application[@Id='Provider' or @Id='Cli']/uap:VisualElements[@AppListEntry='none']"
Assert-HfDrive (@($hidden).Count -eq 2) 'Provider and Cli must be hidden from Start (AppListEntry=none).'

$exclusions = Get-HfDriveManifestNodes -Manifest $manifest `
    -XPath '/f:Package/f:Properties/virtualization:FileSystemWriteVirtualization/virtualization:ExcludedDirectories/virtualization:ExcludedDirectory'
Assert-HfDrive (@($exclusions).Count -eq 1) 'Exactly one virtualization exclusion directory must be declared.'
Assert-HfDrive (@($exclusions)[0].InnerText.Trim() -eq '$(KnownFolder:LocalAppData)\HFDrive') `
    'The state directory must be the only unvirtualized location.'

$caps = Get-HfDriveManifestNodes -Manifest $manifest -XPath '/f:Package/f:Capabilities/rescap:Capability'
$capNames = @($caps | ForEach-Object { $_.GetAttribute('Name') })
Assert-HfDrive ($capNames -contains 'runFullTrust') 'runFullTrust capability is required.'
Assert-HfDrive ($capNames -contains 'unvirtualizedResources') 'unvirtualizedResources capability is required.'

$ignorable = @(($manifest.Package.IgnorableNamespaces -split '\s+') | Where-Object { $_ })
foreach ($ns in @('com', 'desktop4', 'desktop5', 'uap5', 'uap10', 'rescap', 'virtualization')) {
    Assert-HfDrive ($ignorable -contains $ns) "IgnorableNamespaces must contain '$ns'."
}

# ---- Explorer shell command registration ---------------------------------
$shellClsid = Get-HfDriveShellCommandClsid
$surrogateClass = @(Get-HfDriveManifestNodes -Manifest $manifest `
    -XPath "/f:Package/f:Applications/f:Application[@Id='Provider']/f:Extensions/com:Extension/com:ComServer/com:SurrogateServer/com:Class")
Assert-HfDrive (@($surrogateClass).Count -eq 2) 'Exactly two shell COM classes must be registered.'
$customStateClsid = 'A3F2C1B4-5D6E-4F70-9A1B-2C3D4E5F6A7B'
foreach ($class in $surrogateClass) {
    Assert-HfDrive ($class.GetAttribute('Path') -eq 'shell\HfDrive.Shell\HfDrive.Shell.dll') `
        'Shell COM class Path must be shell\HfDrive.Shell\HfDrive.Shell.dll.'
    Assert-HfDrive ($class.GetAttribute('ThreadingModel') -eq 'STA') `
        'Shell COM class must be registered with the STA threading model for com:SurrogateServer.'
}
$classIds = @($surrogateClass | ForEach-Object { $_.GetAttribute('Id') })
Assert-HfDrive ($classIds -contains $shellClsid) "Shell COM class Id must include '$shellClsid'."
Assert-HfDrive ($classIds -contains $customStateClsid) "Shell COM class Id must include '$customStateClsid'."

$shellVerbs = @(Get-HfDriveManifestNodes -Manifest $manifest `
    -XPath "/f:Package/f:Applications/f:Application[@Id='HFDrive']/f:Extensions/desktop4:Extension/desktop4:FileExplorerContextMenus/desktop5:ItemType/desktop5:Verb")
Assert-HfDrive (@($shellVerbs).Count -eq 2) 'The shell verb must be registered exactly twice (files and folders).'
foreach ($verb in $shellVerbs) {
    Assert-HfDrive ($verb.GetAttribute('Clsid') -eq $shellClsid) "Shell verb Clsid must be '$shellClsid'."
    Assert-HfDrive ($verb.GetAttribute('Id') -eq 'HuggingFaceDrive') 'Shell verb Id must be HuggingFaceDrive.'
}
$customState = @(Get-HfDriveManifestNodes -Manifest $manifest `
    -XPath "/f:Package/f:Applications/f:Application[@Id='Provider']/f:Extensions/desktop3:Extension/desktop3:CloudFiles/desktop3:CustomStateHandler")
Assert-HfDrive ($customState.Count -eq 1) 'Exactly one Cloud Files custom state handler must be registered.'
Assert-HfDrive ($customState[0].GetAttribute('Clsid') -eq 'A3F2C1B4-5D6E-4F70-9A1B-2C3D4E5F6A7B') `
    'The custom state handler must use the stable HFDrive CLSID.'
foreach ($handler in @('ThumbnailProviderHandler', 'ExtendedPropertyHandler', 'BannersHandler')) {
    $nodes = @(Get-HfDriveManifestNodes -Manifest $manifest `
        -XPath "/f:Package/f:Applications/f:Application[@Id='Provider']/f:Extensions/desktop3:Extension/desktop3:CloudFiles/desktop3:$handler")
    Assert-HfDrive ($nodes.Count -eq 1) "Exactly one Cloud Files $handler slot must be present."
    Assert-HfDrive ($nodes[0].GetAttribute('Clsid') -like '20000000-*') `
        "The unused $handler slot must use an intentionally unregistered placeholder CLSID."
}
$cloudMenus = @(Get-HfDriveManifestNodes -Manifest $manifest `
    -XPath "/f:Package/f:Applications/f:Application[@Id='Provider']/f:Extensions/desktop3:Extension/desktop3:CloudFiles/desktop3:CloudFilesContextMenus")
Assert-HfDrive ($cloudMenus.Count -eq 1) 'The Cloud Files context-menu slot must be present.'
foreach ($icon in @('syncing.ico', 'synced.ico', 'sync-error.ico')) {
    Assert-HfDrive (Test-Path -LiteralPath (Join-Path $repoRoot "packaging\assets\$icon")) `
        "The packaged sync status icon '$icon' must exist."
}

$itemTypes = @(Get-HfDriveManifestNodes -Manifest $manifest `
    -XPath "/f:Package/f:Applications/f:Application[@Id='HFDrive']/f:Extensions/desktop4:Extension/desktop4:FileExplorerContextMenus/desktop5:ItemType")
$typeValues = @($itemTypes | ForEach-Object { $_.GetAttribute('Type') })
Assert-HfDrive (@($typeValues | Sort-Object) -join ',' -eq '*,Directory') `
    "Context menu ItemTypes must be exactly '*' and 'Directory' (no Directory\Background)."
foreach ($itemType in $itemTypes) {
    Assert-HfDrive ($itemType.GetAttribute('Type') -ne 'Directory\Background') `
        'Directory\Background must not be registered.'
}

# Tokens are rendered at package time; the checked-in template keeps exactly these two.
$template = Get-Content -LiteralPath $manifestPath -Raw
$tokens = @([regex]::Matches($template, '\{\{[A-Z0-9_]+\}\}') | ForEach-Object { $_.Value })
Assert-HfDrive (@($tokens | Sort-Object -Unique) -join ',' -eq '{{HFDRIVE_PACKAGE_PUBLISHER}},{{HFDRIVE_PACKAGE_VERSION}}') `
    'The manifest must contain exactly the publisher and version template tokens.'

# ---- Assets ---------------------------------------------------------------
$assetDir = Join-Path $repoRoot 'packaging\assets'
$assetRefs = @([regex]::Matches($template, 'assets\\[A-Za-z0-9]+\.png') | ForEach-Object { $_.Value })
foreach ($ref in ($assetRefs | Sort-Object -Unique)) {
    Assert-HfDrive (Test-Path -LiteralPath (Join-Path $assetDir ([System.IO.Path]::GetFileName($ref)))) `
        "Manifest asset '$ref' must exist in packaging\assets."
}

# ---- Script parse checks --------------------------------------------------
$scriptFiles = @(
    (Join-Path $repoRoot 'packaging\Packaging.Common.ps1'),
    (Join-Path $repoRoot 'packaging\assets\Generate-HfDriveAssets.ps1'),
    (Join-Path $repoRoot 'scripts\package.ps1'),
    (Join-Path $repoRoot 'scripts\install-dev.ps1'),
    (Join-Path $repoRoot 'scripts\upgrade.ps1'),
    (Join-Path $repoRoot 'scripts\New-HfDriveDevCertificate.ps1'),
    (Join-Path $repoRoot 'scripts\Install-HfDriveDevCertificateTrust.ps1'),
    (Join-Path $repoRoot 'scripts\verify-lifecycle.ps1')
)
foreach ($scriptFile in $scriptFiles) {
    Assert-HfDrive (Test-Path -LiteralPath $scriptFile) "Missing script '$scriptFile'."
    $tokens2 = $null
    $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($scriptFile, [ref]$tokens2, [ref]$errors)
    Assert-HfDrive (@($errors).Count -eq 0) "Parse errors in '${scriptFile}': $(@($errors | ForEach-Object Message) -join '; ')"
}

# ---- Certificate-action containment --------------------------------------
foreach ($scriptFile in $scriptFiles) {
    $name = [System.IO.Path]::GetFileName($scriptFile)
    $text = Get-Content -LiteralPath $scriptFile -Raw
    if ($name -eq 'New-HfDriveDevCertificate.ps1') { continue }
    Assert-HfDrive ($text -notmatch 'New-SelfSignedCertificate') `
        "'$name' must not create certificates (only New-HfDriveDevCertificate.ps1 may)."
    if ($name -eq 'Install-HfDriveDevCertificateTrust.ps1') { continue }
    Assert-HfDrive ($text -notmatch 'Import-Certificate') `
        "'$name' must not import/trust certificates (only Install-HfDriveDevCertificateTrust.ps1 may)."
}
$trustScript = Get-Content -LiteralPath (Join-Path $repoRoot 'scripts\Install-HfDriveDevCertificateTrust.ps1') -Raw
Assert-HfDrive ($trustScript -match 'ConfirmTrust') 'The trust script must require explicit user authorization.'

# ---- Helper behavior ------------------------------------------------------
$good = ConvertTo-HfDriveVersion -Text '0.1.0.0'
Assert-HfDrive ($good.ToString() -eq '0.1.0.0') 'Version parsing must accept a four-part version.'
foreach ($bad in @('1.0.0', '1.0', '1.0.0.0.0', '70000.0.0.0', '1.0.0.-1', 'a.b.c.d', '')) {
    $rejected = $false
    try { $null = ConvertTo-HfDriveVersion -Text $bad } catch { $rejected = $true }
    Assert-HfDrive $rejected "Version parsing must reject '$bad'."
}

Assert-HfDrive (Test-HfDriveDistinguishedNameEqual -Left 'CN=HFDrive Development' -Right 'CN=HFDrive Development') `
    'Identical distinguished names must compare equal.'
Assert-HfDrive (-not (Test-HfDriveDistinguishedNameEqual -Left 'CN=HFDrive Development' -Right 'CN=Other')) `
    'Different distinguished names must not compare equal.'
Assert-HfDrive (Test-HfDriveDistinguishedNameEqual -Left 'CN=A, O=B' -Right 'O=B, CN=A') `
    'Distinguished-name comparison must be order-insensitive.'

$tzRejected = $false
try { Test-HfDriveTimestampUrl -Url 'http://timestamp.example' | Out-Null } catch { $tzRejected = $true }
Assert-HfDrive $tzRejected 'Timestamp URL validation must reject plain http.'
Test-HfDriveTimestampUrl -Url 'https://timestamp.example/rfc3161' | Out-Null

# ---- Unsigned development-only package mode --------------------------------
$packageScript = Get-Content -LiteralPath (Join-Path $repoRoot 'scripts\package.ps1') -Raw
Assert-HfDrive ($packageScript -match '\[switch\]\$Unsigned') 'Unsigned development mode must be explicit.'
Assert-HfDrive ($packageScript -match 'Production packages must be signed and timestamped; -Unsigned is development-only') `
    'Production must reject unsigned packaging.'
Assert-HfDrive ($packageScript -match 'if \(-not \$Unsigned\)') 'Certificate discovery/signing must be conditional on signed mode.'
Assert-HfDrive ($packageScript -match 'Unsigned development package: no certificate discovery, signing, trust, or install') `
    'Unsigned mode must state that no certificate/trust/install action occurs.'
Assert-HfDrive ($packageScript -match '\$priRoot = Join-Path \$stagingDir ''pri-root''') `
    'PRI generation must use an isolated application-owned staging root.'
Assert-HfDrive ($packageScript -match 'Copy-Item -LiteralPath \$assetDir -Destination \(Join-Path \$priRoot ''assets''\)') `
    'PRI generation must stage application-owned assets.'
Assert-HfDrive ($packageScript -match 'Copy-Item -Path \(Join-Path \$layoutDir ''\*\.xbf''\)') `
    'PRI generation must stage compiled XAML separately from the desktop publish tree.'
Assert-HfDrive ($packageScript -match 'startIndexAt = ''\.''') `
    'PRI generation must index the isolated root, not WinUI publish output.'
Assert-HfDrive ($packageScript -match 'shell\\HfDrive\.Shell\\HfDrive\.Shell\.dll') `
    'package.ps1 must stage the shell COM DLL at the manifest path shell\HfDrive.Shell\HfDrive.Shell.dll.'
Assert-HfDrive ($packageScript -match 'Path="shell\\HfDrive\.Shell\\HfDrive\.Shell\.dll"') `
    'package.ps1 must verify the rendered manifest registers exactly the staged shell DLL path.'
$buildScript = Get-Content -LiteralPath (Join-Path $repoRoot 'scripts\build.ps1') -Raw
Assert-HfDrive ($buildScript -match 'cargo test -p hfdrive-shell --locked --target x86_64-pc-windows-msvc') `
    'build.ps1 must run the deterministic Rust shell contract tests.'
$appxManifest = Get-Content -LiteralPath (Join-Path $repoRoot 'packaging\AppxManifest.xml') -Raw
Assert-HfDrive ($appxManifest -match '<uap5:AppExecutionAlias uap10:Subsystem="console">') `
    'Console subsystem must be declared on uap5:AppExecutionAlias, not uap5:Extension or uap5:ExecutionAlias.'
Assert-HfDrive ($appxManifest -match 'uap10:SupportsMultipleInstances="true"') `
    'Console applications must declare SupportsMultipleInstances=true.'

Write-Output "Packaging static regression: passed ($([System.Management.Automation.PSParser]::Tokenize((Get-Content -LiteralPath $manifestPath -Raw), [ref]$null).Count) manifest tokens)"
