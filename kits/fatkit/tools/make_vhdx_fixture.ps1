# Builds partitioned disk images (GPT and MBR) and VHDX files with sfdisk, dosfstools, mtools and qemu-img in a
# throwaway Linux container and writes them to the directory given as the first argument (outside the repository).
# Needs Docker with Linux containers and network access for `apk add`. The images are never committed. Then:
#   $env:FATKIT_VHDX_FIXTURE = "<OutDir>\gpt.vhdx"; cargo test -p fatkit-cli
param([Parameter(Mandatory = $true)][string]$OutDir)
New-Item -ItemType Directory -Force $OutDir | Out-Null
$out = (Resolve-Path $OutDir).Path
$tools = (Resolve-Path $PSScriptRoot).Path
docker run --rm -v "${out}:/out" -v "${tools}:/tools:ro" alpine:3 sh -c "apk add -q sfdisk dosfstools mtools qemu-img python3 && python3 /tools/populate_vhdx.py /out"
