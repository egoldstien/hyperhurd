# Builds FAT12/16/32 test volumes with dosfstools and mtools in a throwaway Linux container and writes them
# to the directory given as the first argument (outside the repository). Needs Docker with Linux containers
# and network access for `apk add`. The images are never committed.
param([Parameter(Mandatory = $true)][string]$OutDir)
New-Item -ItemType Directory -Force $OutDir | Out-Null
$out = (Resolve-Path $OutDir).Path
$tools = (Resolve-Path $PSScriptRoot).Path
docker run --rm -v "${out}:/out" -v "${tools}:/tools:ro" alpine:3 sh -c "apk add -q dosfstools mtools python3 && python3 /tools/populate.py /out"
