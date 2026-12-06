# frozen_string_literal: true
#
# Compatibilidad Obsidian → Chirpy
# ---------------------------------
# Permite pegar una nota de Obsidian casi sin tocarla:
#
#   > [!tip] Título            → bloque "prompt" de Chirpy (tip / info / warning / danger)
#   ![[captura.png]]           → ![captura](captura.png)   (relativo a media_subpath)
#   ![[captura.png|600]]       → misma imagen con ancho 600 px
#   [[Otra nota|alias]]        → texto plano "alias" (los wikilinks no existen en la web)
#
# Además, cada post sin `media_subpath` recibe /assets/img/<slug>, así que las
# imágenes de un post van en assets/img/<slug-del-post>/.
#
# Nada de esto toca el contenido de los bloques de código (``` o ~~~) ni el código en línea.
# Funciona porque el sitio se construye con GitHub Actions (GitHub Pages "clásico"
# no ejecuta plugins propios).

module ObsidianCompat
  CALLOUT_TYPES = {
    'info'    => %w[note info abstract summary tldr todo question help faq example quote cite],
    'tip'     => %w[tip hint important success check done],
    'warning' => %w[warning caution attention],
    'danger'  => %w[danger error bug failure fail missing]
  }.flat_map { |prompt, names| names.map { |n| [n, prompt] } }.to_h.freeze

  CALLOUT_START = /\A>\s*\[!([\w-]+)\][+-]?\s*(.*)\z/.freeze
  FENCE         = /\A(?:>\s?)*\s*(```|~~~)/.freeze
  EMBED         = /!\[\[([^\]|]+?)(?:\|([^\]]*))?\]\]/.freeze
  WIKILINK      = /\[\[([^\]|]+?)(?:\|([^\]]*))?\]\]/.freeze
  IMAGE_EXT     = /\.(png|jpe?g|gif|webp|svg|avif|bmp)\z/i.freeze

  module_function

  def convert(content)
    out = []
    in_fence = false
    callout = nil

    content.each_line(chomp: true) do |line|
      quoted = line.start_with?('>')

      # Fin del callout: la primera línea que ya no empieza por ">".
      # El IAL de kramdown tiene que ir pegado justo debajo del blockquote.
      if callout && !quoted
        out << "{: .prompt-#{callout} }" << ''
        callout = nil
      end

      if line.match?(FENCE)
        in_fence = !in_fence
        out << line
        next
      end

      if in_fence
        out << line
        next
      end

      if (m = line.match(CALLOUT_START))
        # Dos callouts seguidos sin línea en blanco entre ellos
        out << "{: .prompt-#{callout} }" << '' if callout
        callout = CALLOUT_TYPES.fetch(m[1].downcase, 'info')
        title = m[2].strip
        title = m[1].capitalize if title.empty?
        out << "> **#{inline(title)}**" << '>'
        next
      end

      out << inline(line)
    end

    out << "{: .prompt-#{callout} }" if callout
    out.join("\n") + "\n"
  end

  # Transforma embeds y wikilinks fuera del código en línea (`...`).
  def inline(line)
    return line unless line.include?('[[')

    line.split(/(`+[^`]*`+)/).each_with_index.map do |part, i|
      next part if i.odd? # trozo de código en línea: intacto

      part = part.gsub(EMBED) { embed(Regexp.last_match(1), Regexp.last_match(2)) }
      part.gsub(WIKILINK) { label(Regexp.last_match(1), Regexp.last_match(2)) }
    end.join
  end

  def embed(target, option)
    target = target.strip
    return label(target, option) unless target.match?(IMAGE_EXT)

    file = File.basename(target) # Obsidian puede incluir carpetas: "adjuntos/img.png"
    alt  = File.basename(file, File.extname(file))
    src  = file.gsub(' ', '%20')
    size = option.to_s.strip[/\A\d+/]
    size ? "![#{alt}](#{src}){: w=\"#{size}\" }" : "![#{alt}](#{src})"
  end

  def label(target, alias_text)
    text = alias_text.to_s.strip
    text = target.split('#').first.to_s.strip if text.empty?
    text
  end
end

# Imágenes del post en /assets/img/<slug> por defecto
Jekyll::Hooks.register :site, :post_read do |site|
  site.posts.docs.each do |post|
    post.data['media_subpath'] ||= "/assets/img/#{post.data['slug']}"
  end
end

Jekyll::Hooks.register :posts, :pre_render do |post|
  next unless %w[.md .markdown].include?(post.extname.downcase)

  post.content = ObsidianCompat.convert(post.content)
end
