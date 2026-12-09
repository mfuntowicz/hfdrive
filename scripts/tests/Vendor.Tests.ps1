<#
.SYNOPSIS
    Static regression tests for the vendored xet-core surface (no network, no
    packaging actions): the published archives' identity, the patch deltas'
    byte-exact reconstruction, the consumer builds of the reconstructed trees,
    and the line-ending contract that makes the reconstruction comparison
    valid.

.DESCRIPTION
    Dot-source and run:
        pwsh -NoProfile -File scripts/tests/Vendor.Tests.ps1
    Exits nonzero by throwing on the first failure. Validates:
      - the checksum-pinned `.crate` archives are the ones the deltas were
        generated from (README provenance);
      - every `vendor/xet-core/*.patch` applies to a fresh archive extract and
        the result matches the working tree byte for byte (including
        `Cargo.lock`), so a delta can never drift from its sources again;
      - the reconstructed trees build as a consumer would build them: the
        locked native `xet-client` resolves exactly the delta's lockfile (never
        an older `tokio-retry` without `RetryIf::start`), and the standalone
        SDK builds for wasm through the sibling patched crates (the
        transport-budget body gate is what that exercises);
      - binary assets (e.g. the deduplication PDF) are `-text` and keep their
        archive bytes through Git's clean filter — the reconstruction target
        is the canonical blob, not a normalized copy.
#>
$ErrorActionPreference = 'Stop'

$repo = Resolve-Path (Join-Path $PSScriptRoot '../..')
$vendor = Join-Path $repo 'vendor/xet-core'

$provenance = @{
    'xet-data' = '4bee6a38a72ce254d6e9c952e6a1cc559258dbeee7af02c07e85fc09f2f99653'
    'hf-xet'   = 'bdb202f8910aade02b4e235a24007b24645bac466607023588fde19aba0fe062'
}

function Get-CrateArchive([string]$name) {
    $cache = Join-Path $env:USERPROFILE '.cargo/registry/cache'
    if (-not (Test-Path $cache)) { throw "No local registry cache at $cache." }
    $hit = Get-ChildItem -Path $cache -Recurse -Filter "$name-*.crate" -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if (-not $hit) { throw "The pinned $name archive is not present in the local registry cache." }
    return $hit.FullName
}

foreach ($crate in $provenance.Keys) {
    $actual = (Get-FileHash -Algorithm SHA256 (Get-CrateArchive $crate)).Hash.ToLowerInvariant()
    if ($actual -ne $provenance[$crate]) {
        throw "$crate archive hash $actual does not match the pinned $($provenance[$crate])."
    }
}

# Extract under the repo so the pinned toolchain applies to the consumer builds.
$work = Join-Path $repo ('target/vendor-tests-' + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $siblingRoot = Join-Path $work 'siblings'
    New-Item -ItemType Directory -Path $siblingRoot | Out-Null

    foreach ($patch in Get-ChildItem -Path $vendor -Filter '*.patch') {
        $crateName = $patch.BaseName
        $stage = Join-Path $work "stage-$crateName"
        New-Item -ItemType Directory -Path $stage | Out-Null
        tar -xf (Get-CrateArchive $crateName) -C $stage
        $source = Get-ChildItem -Path $stage -Directory | Select-Object -First 1

        # Apply the delta exactly as a reconstructing consumer would.
        Push-Location $source.FullName
        try {
            $apply = git apply -p8 --whitespace=nowarn $patch.FullName 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw "$($patch.Name) does not apply to a fresh $($crateName) extract: $apply"
            }
        } finally {
            Pop-Location
        }

        # Compare with the working tree byte for byte — the delta must never
        # drift from the sources it was generated from (Cargo.lock included).
        $target = Join-Path $vendor $crateName
        $drift = & git --no-pager diff --no-index --name-only -- $source.FullName $target 2>$null |
            Where-Object { $_ -and ($_ -notmatch '\.cargo-ok$') }
        if ($drift) {
            throw "$($patch.Name) reconstructs a tree that differs from $target`: $drift"
        }

        Move-Item $source.FullName (Join-Path $siblingRoot $crateName)
    }

    # The staged trees live under the repo so the pinned toolchain applies;
    # mark each as its own workspace so cargo never resolves the parent.
    foreach ($sibling in @('xet-data', 'hf-xet', 'xet-client')) {
        Add-Content -Path (Join-Path $siblingRoot "$sibling/Cargo.toml") -Value "`n[workspace]`n"
    }

    # Consumer build 1: the locked native client resolves exactly the delta's
    # lockfile.
    Push-Location (Join-Path $siblingRoot 'xet-client')
    try {
        cargo check --locked 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw 'The locked reconstructed xet-client does not build with its own Cargo.lock.'
        }
    } finally {
        Pop-Location
    }

    # Consumer build 2: the standalone SDK builds for wasm through the sibling
    # patched crates.
    Push-Location (Join-Path $siblingRoot 'hf-xet')
    try {
        cargo check --target wasm32-unknown-unknown 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw 'The standalone reconstructed SDK does not build for wasm.'
        }
    } finally {
        Pop-Location
    }

    # Binary assets keep their archive bytes: the reconstruction comparison
    # targets the canonical blob, so neither the working copy nor Git's clean
    # filter may rewrite them.
    $pdf = Join-Path $vendor 'xet-data/src/deduplication/parallel chunking.pdf'
    if (Test-Path $pdf) {
        Push-Location $repo
        try {
            $attr = git check-attr text -- $pdf
            if ($attr -notmatch 'text: unset') {
                throw "The binary asset must be marked -text; git reports: $attr"
            }
        } finally {
            Pop-Location
        }
        $pdfCheck = Join-Path $work 'pdf-check'
        New-Item -ItemType Directory -Path $pdfCheck | Out-Null
        tar -xf (Get-CrateArchive 'xet-data') -C $pdfCheck
        $archivePdf = Get-ChildItem -Path $pdfCheck -Recurse -Filter 'parallel chunking.pdf' |
            Select-Object -First 1
        if (-not $archivePdf) {
            throw 'The pinned xet-data archive must contain the binary asset.'
        }
        $archiveHash = (Get-FileHash -Algorithm SHA256 $archivePdf.FullName).Hash
        $workingHash = (Get-FileHash -Algorithm SHA256 $pdf).Hash
        if ($archiveHash -ne $workingHash) {
            throw "The binary asset's bytes drifted from the archive ($workingHash != $archiveHash): byte reconstruction would break."
        }
    }
} finally {
    Remove-Item -Recurse -Force $work
}

Write-Output 'Vendor reconstruction and line-ending regression: passed'
