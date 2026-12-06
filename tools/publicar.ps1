<#
.SYNOPSIS
  Copia una nota de Obsidian al blog: la renombra a _posts/AAAA-MM-DD-slug.md,
  le añade front matter si no tiene y copia sus imágenes a assets/img/<slug>/.

.EXAMPLE
  .\tools\publicar.ps1 -Nota "C:\Obsidian\HTB\Cicada.md" -Vault "C:\Obsidian" -Slug htb-cicada -Categoria Writeups,HTB -Tags htb,windows,ad
#>
param(
  [Parameter(Mandatory)] [string] $Nota,
  [Parameter(Mandatory)] [string] $Vault,
  [string]   $Slug,
  [string[]] $Categoria = @('Notas'),
  [string[]] $Tags = @()
)
$ErrorActionPreference = 'Stop'
$blog  = Split-Path $PSScriptRoot -Parent
$titulo = [IO.Path]::GetFileNameWithoutExtension($Nota)

function ConvertTo-Slug([string] $s) {
  $n = $s.Normalize([Text.NormalizationForm]::FormD)
  $n = -join ($n.ToCharArray() | Where-Object { [Globalization.CharUnicodeInfo]::GetUnicodeCategory($_) -ne 'NonSpacingMark' })
  (($n.ToLower() -replace '[^a-z0-9]+', '-') -replace '^-|-$', '')
}
if (-not $Slug) { $Slug = ConvertTo-Slug $titulo }

$texto = [IO.File]::ReadAllText((Resolve-Path $Nota), [Text.Encoding]::UTF8)

# Front matter si la nota no lo trae
if (-not $texto.StartsWith('---')) {
  $fecha = Get-Date -Format 'yyyy-MM-dd HH:mm:ss zz00'
  $fm = @(
    '---'
    "title: `"$titulo`""
    "date: $fecha"
    "categories: [$($Categoria -join ', ')]"
    "tags: [$($Tags -join ', ')]"
    'description: ""'
    '---'
    ''
  ) -join "`n"
  $texto = $fm + $texto
}

# Imágenes: ![[img.png]], ![[img.png|600]] y ![alt](img.png) (rutas relativas)
$imgDir = Join-Path $blog "assets\img\$Slug"
$refs = [regex]::Matches($texto, '!\[\[([^\]|]+)|!\[[^\]]*\]\((?!https?:)([^)\s]+)')
foreach ($m in $refs) {
  $nombre = if ($m.Groups[1].Success) { $m.Groups[1].Value } else { [uri]::UnescapeDataString($m.Groups[2].Value) }
  $nombre = Split-Path $nombre.Trim() -Leaf
  if ($nombre -notmatch '\.(png|jpe?g|gif|webp|svg|avif|bmp)$') { continue }
  $origen = Get-ChildItem -Path $Vault -Recurse -File -Filter $nombre -ErrorAction SilentlyContinue | Select-Object -First 1
  if (-not $origen) { Write-Warning "No encontré '$nombre' en el vault"; continue }
  New-Item -ItemType Directory -Force $imgDir | Out-Null
  Copy-Item $origen.FullName (Join-Path $imgDir $nombre) -Force
  Write-Host "  imagen  -> assets/img/$Slug/$nombre"
}

# En el post las imágenes se referencian solo por nombre (media_subpath pone la carpeta)
$texto = [regex]::Replace($texto, '(!\[[^\]]*\]\()(?!https?:)[^)\s]*/([^/)\s]+\))', '$1$2')
$texto = [regex]::Replace($texto, '!\[\[[^\]|]*/([^\]/|]+)', '![[$1')

$destino = Join-Path $blog ("_posts\{0}-{1}.md" -f (Get-Date -Format 'yyyy-MM-dd'), $Slug)
[IO.File]::WriteAllText($destino, $texto, (New-Object Text.UTF8Encoding($false)))
Write-Host "Post creado: $destino"
Write-Host "Revisa el front matter (categorías, tags, description) y haz commit + push."
