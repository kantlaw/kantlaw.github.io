# Kan — blog de ciberseguridad

Jekyll + [Chirpy 7.6](https://github.com/cotes2020/jekyll-theme-chirpy), desplegado en GitHub Pages con GitHub Actions.

## Estructura

```text
kan-blog/
├── .github/workflows/pages-deploy.yml   # build + htmlproofer + deploy a Pages
├── _config.yml                          # configuración del sitio (busca "CAMBIAR")
├── Gemfile                              # jekyll-theme-chirpy ~> 7.6
├── index.html                           # portada (layout home del tema)
├── _data/
│   ├── contact.yml                      # iconos: GitHub, HTB, RSS
│   └── share.yml                        # botones de compartir
├── _plugins/
│   ├── obsidian-compat.rb               # callouts > [!tip], ![[img.png]], [[wikilinks]]
│   └── posts-lastmod-hook.rb            # fecha de "última actualización" desde git
├── _tabs/                               # pestañas de la barra lateral
│   ├── about.md                         # Sobre mí + certificaciones
│   ├── archives.md · categories.md · tags.md
├── _posts/                              # los posts publicados (AAAA-MM-DD-slug.md)
├── _templates/                          # plantillas (Jekyll ignora carpetas con "_" que no conoce)
│   ├── writeup.md                       # Resumen · Recon · Foothold · Escalada · Lecciones · Remediación
│   └── nota.md                          # cheatsheets / investigación / notas
├── assets/
│   ├── css/jekyll-theme-chirpy.scss     # tema oscuro terminal, acento violeta/azul
│   └── img/<slug-del-post>/             # imágenes de cada post
└── tools/publicar.ps1                   # copia una nota de Obsidian a _posts/ con sus imágenes
```

## 1. Crear el repositorio

1. En GitHub: **New repository** → nombre exacto **`kantlaw.github.io`** → público → sin README.
2. En `_config.yml`, `_data/contact.yml` y `_tabs/about.md`, sustituye todo lo marcado con `CAMBIAR`
   (solo quedan opcionales: zona horaria, comentarios, analítica).
3. Sube el contenido de esta carpeta:

   ```powershell
   cd C:\ClaudeKant\kan-blog
   git init -b main
   git add .
   git commit -m "Blog inicial con Chirpy"
   git remote add origin https://github.com/kantlaw/kantlaw.github.io.git
   git push -u origin main
   ```

4. En el repo: **Settings → Pages → Build and deployment → Source: GitHub Actions**.
   (Si lo dejas en "Deploy from a branch", GitHub no ejecuta los plugins y el sitio sale roto.)
5. Pestaña **Actions**: el workflow *Build and Deploy* tarda 1–3 min. Al terminar en verde, el
   blog está en `https://kantlaw.github.io`.

## 2. `_config.yml` — lo importante

| Clave | Valor | Para qué |
| --- | --- | --- |
| `lang` | `es-ES` | Interfaz en español |
| `timezone` | `America/Bogota` | Fechas de los posts (UTC-5) |
| `url` | `https://kantlaw.github.io` | URLs absolutas, RSS, SEO (sin `/` final) |
| `github.username` | tu usuario | Icono de GitHub de la barra lateral |
| `social.name` / `links` | Kan + perfiles | Autor por defecto y copyright |
| `theme_mode` | `dark` | Fuerza el modo oscuro (vacío = sigue al sistema + interruptor) |
| `avatar` | `/assets/img/avatar.png` | Tu foto/logo en la barra lateral |
| `comments.provider` | `giscus` (opcional) | Comentarios vía GitHub Discussions |

El resto (kramdown, colecciones, permalinks, archives) es lo que necesita el tema: no lo toques.

## 3. El workflow de Actions

`.github/workflows/pages-deploy.yml` es el oficial de chirpy-starter:

1. **checkout** con `fetch-depth: 0` (historial completo para la fecha de "actualizado").
2. **setup-ruby 3.4** + `bundler-cache` (instala las gemas del `Gemfile` y las cachea).
3. **`jekyll build`** con `JEKYLL_ENV=production` → aquí se ejecuta `_plugins/obsidian-compat.rb`.
4. **htmlproofer**: falla si hay imágenes o enlaces internos rotos. Si el build se pone en rojo,
   mira este paso: casi siempre es una imagen que no subiste o un nombre mal escrito.
5. **upload-pages-artifact** + **deploy-pages**: publica `_site/`.

Se lanza en cada `push` a `main` y a mano desde *Actions → Build and Deploy → Run workflow*.

## 4. Publicar un post desde Obsidian

### Opción A — script (recomendado)

```powershell
cd C:\ClaudeKant\kan-blog
.\tools\publicar.ps1 -Nota "C:\Vault\HTB\Cicada.md" -Vault "C:\Vault" -Slug htb-cicada -Categoria Writeups,HTB -Tags htb,windows,ad
```

El script:

- crea `_posts/AAAA-MM-DD-htb-cicada.md` (UTF-8 sin BOM);
- le añade front matter si la nota no lo tiene;
- busca en el vault cada imagen que la nota use (`![[x.png]]` o `![](x.png)`) y la copia a
  `assets/img/htb-cicada/`;
- deja las referencias solo con el nombre del archivo.

Revisa el front matter, y luego:

```powershell
git add . ; git commit -m "Writeup: HTB Cicada" ; git push
```

### Opción B — a mano

1. Copia la nota a `_posts/2026-12-06-htb-cicada.md` (fecha + slug en minúsculas, con guiones).
2. Pega arriba el front matter de `_templates/writeup.md` y rellénalo.
3. Copia las imágenes a `assets/img/htb-cicada/` (la carpeta se llama igual que el slug, **sin fecha**).
4. `git add`, `commit`, `push`.

### Lo que funciona tal cual desde Obsidian

| En Obsidian | En el blog |
| --- | --- |
| `> [!note]`, `[!info]`, `[!question]`, `[!example]` | prompt azul (info) |
| `> [!tip]`, `[!success]`, `[!important]` | prompt verde (tip) |
| `> [!warning]`, `[!caution]` | prompt amarillo (warning) |
| `> [!danger]`, `[!bug]`, `[!failure]`, `[!error]` | prompt rojo (danger) |
| `![[captura.png]]` / `![[captura.png\|600]]` | imagen (con ancho de 600 px) |
| `[[Otra nota\|alias]]` | texto plano "alias" |
| Bloques ```` ```bash ```` , ```` ```powershell ```` , ```` ```console ```` … | resaltado con Rouge + botón de copiar |
| Tablas, listas, `código en línea`, notas al pie | igual |

Ajustes recomendados en Obsidian (**Settings → Files and links**):

- *Default location for new attachments*: **In subfolder under current folder** (p. ej. `adjuntos`).
- Renombra las capturas tipo `Pasted image 2026….png` a algo como `nmap.png` antes de publicar
  (los espacios funcionan, pero quedan URLs feas).
- Si quieres usar las plantillas desde Obsidian, copia `_templates/` a tu vault y apúntala en
  el plugin core *Templates*.

### Reglas para no romper el build

- En los posts escribe las imágenes **solo por nombre** (`nmap.png`), nunca con `/assets/...`:
  el plugin fija `media_subpath: /assets/img/<slug>` y Chirpy lo antepone siempre.
- Categorías: máximo 2 niveles → `[Writeups, HTB]`, `[Writeups, TryHackMe]`, `[Cheatsheets]`,
  `[Investigación]`, `[Notas]`.
- Etiquetas en minúsculas: plataforma (`htb`, `thm`), SO (`linux`, `windows`) y técnica
  (`web`, `ad`, `privesc`, `pivoting`, `kerberos`…).
- **Máquinas activas de HTB**: sus términos prohíben publicar writeups hasta que se retiran.
  Escríbelos en `_drafts/` (no se publican) y muévelos a `_posts/` cuando la máquina se retire.
- No pegues flags, hashes reales de terceros ni datos de clientes/engagements.

## Probar en local (opcional)

Necesitas Ruby 3.x con DevKit ([rubyinstaller.org](https://rubyinstaller.org)):

```powershell
bundle install
bundle exec jekyll serve --drafts
```

Y abre `http://127.0.0.1:4000`.
