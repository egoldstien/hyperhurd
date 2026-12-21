param([string]$Raw, [string]$Vhd)
# Turn a raw disk image into a fixed VHD by copying it and appending the 512-byte footer (VHD spec 1.0).
$size = (Get-Item -LiteralPath $Raw).Length
if ($size % 512) { throw "image size not a multiple of 512" }
$total = [uint64]($size / 512)

if ($total -gt 65535*16*255) { $total = 65535*16*255 }
if ($total -ge 65535*16*63) { $spt=255; $heads=16; $cth=[math]::Floor($total/$spt) }
else {
  $spt=17; $cth=[math]::Floor($total/$spt); $heads=[math]::Floor(($cth+1023)/1024)
  if ($heads -lt 4) { $heads=4 }
  if ($cth -ge $heads*1024 -or $heads -gt 16) { $spt=31; $heads=16; $cth=[math]::Floor($total/$spt) }
  if ($cth -ge $heads*1024) { $spt=63; $heads=16; $cth=[math]::Floor($total/$spt) }
}
$cyl = [math]::Floor($cth/$heads)

$f = New-Object byte[] 512
function Put([byte[]]$b, [int]$off, [uint64]$v, [int]$n) { for ($i=0;$i -lt $n;$i++) { $b[$off+$i] = [byte](($v -shr (8*($n-1-$i))) -band 0xFF) } }
[Text.Encoding]::ASCII.GetBytes('conectix').CopyTo($f,0)
Put $f 8 2 4                       # features (reserved bit)
Put $f 12 0x00010000 4             # file format version
Put $f 16 ([uint64]::MaxValue) 8   # data offset (none for fixed)
$epoch = [DateTime]::SpecifyKind([DateTime]'2000-01-01', 'Utc')
Put $f 24 ([uint64]([DateTime]::UtcNow - $epoch).TotalSeconds) 4
[Text.Encoding]::ASCII.GetBytes('hurd').CopyTo($f,28)
Put $f 32 0x00010000 4
Put $f 36 0x5769326B 4             # "Wi2k"
Put $f 40 $size 8                  # original size
Put $f 48 $size 8                  # current size
Put $f 56 $cyl 2; Put $f 58 $heads 1; Put $f 59 $spt 1
Put $f 60 2 4                      # disk type: fixed
([guid]::NewGuid().ToByteArray()).CopyTo($f,68)
$sum = [uint32]0; foreach ($b in $f) { $sum += $b }
Put $f 64 ([uint32]([uint32]::MaxValue - $sum)) 4   # one's complement checksum

Copy-Item -LiteralPath $Raw -Destination $Vhd -Force
$fs = [IO.File]::Open($Vhd, 'Append', 'Write'); $fs.Write($f,0,512); $fs.Close()
"{0} -> {1} (C={2} H={3} S={4}, {5} bytes)" -f $Raw, $Vhd, $cyl, $heads, $spt, (Get-Item $Vhd).Length
