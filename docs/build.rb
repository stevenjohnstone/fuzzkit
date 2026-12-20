#!/usr/bin/env ruby
# frozen_string_literal: true

# Build docs/index.html from docs/index.md (zero external gem dependencies).
# Usage: ruby docs/build.rb

require "cgi"

module DocsBuilder
  SRC = File.expand_path("index.md", __dir__)
  OUT = File.expand_path("index.html", __dir__)

  module_function

  def esc(str)
  CGI.escapeHTML(str.to_s)
  end

  def render_inline(text)
  # Preserve inline code spans first so markdown inside `...` is untouched.
  code_spans = []
  s = text.gsub(/`([^`]+)`/) do
    idx = code_spans.length
    code_spans << "<code>#{esc(Regexp.last_match(1))}</code>"
    "\u0000CODE#{idx}\u0000"
  end

  # Links: [label](href)
  links = []
  s = s.gsub(/\[([^\]]+)\]\(([^)]+)\)/) do
    idx = links.length
    label = render_inline_no_links(Regexp.last_match(1), code_spans)
    href = esc(Regexp.last_match(2))
    links << %(<a href="#{href}">#{label}</a>)
    "\u0000LINK#{idx}\u0000"
  end

  s = render_inline_no_links(s, code_spans)
  s.gsub(/\u0000LINK(\d+)\u0000/) { links[Regexp.last_match(1).to_i] }
  end

  def render_inline_no_links(text, code_spans)
  s = esc(text)
  s = s.gsub(/\*\*([^*]+)\*\*/, '<strong>\1</strong>')
  s = s.gsub(/\*([^*]+)\*/, '<em>\1</em>')
  s.gsub(/\u0000CODE(\d+)\u0000/) { code_spans[Regexp.last_match(1).to_i] }
  end

  def render_ledger(block)
  lines = block.lines.map(&:chomp).map do |line|
    escaped = esc(line)
    if line.start_with?("TARGET", "BUG CLASS", "---")
      %(<span class="m">#{escaped}</span>)
    elsif line.start_with?("TOTAL PUBLIC")
      escaped
        .sub(/\ATOTAL PUBLIC/, '<span class="a">TOTAL PUBLIC</span>')
        .sub(/(\s+)(\d+)(\s+)(\d+)(\s+)(\[[^\]]+\])/) do
          "#{Regexp.last_match(1)}<span class=\"a\">#{Regexp.last_match(2)}</span>" \
          "#{Regexp.last_match(3)}<span class=\"g\">#{Regexp.last_match(4)}</span>" \
          "#{Regexp.last_match(5)}#{colorize_bar(Regexp.last_match(6), 'g')}"
        end
    else
      escaped = escaped.gsub(/(\([^)]*\))/) { %(<span class="m">#{Regexp.last_match(1)}</span>) }
      escaped = escaped.gsub(/(\[[^\]]+\])/) do
        bar = Regexp.last_match(1)
        cls = bar.count("#") >= 7 ? "g" : "a"
        colorize_bar(bar, cls)
      end
      escaped
    end
  end
  %(<pre class="ledger">#{lines.join("\n")}</pre>)
  end

  def colorize_bar(bar, cls)
  inner = bar[1..-2]
  filled = inner.gsub(/(\.+)/, '<span class="m">\1</span>')
  %(<span class="#{cls}">[#{filled}]</span>)
  end

  def render_ruby_block(block)
  lines = block.lines.map(&:chomp).map do |line|
    if line.lstrip.start_with?("#")
      %(<span class="m">#{esc(line)}</span>)
    else
      out = esc(line)
      out = out.gsub(/(&quot;[^&]*?&quot;)/, '<span class="c">\1</span>')
      out = out.gsub(/\b(FuzzKit\.campaign|do|end)\b/, '<span class="g">\1</span>')
      out
    end
  end
  %(<pre class="diagram">#{lines.join("\n")}</pre>)
  end

  def render_shell_block(block)
  lines = block.lines.map(&:chomp).map do |line|
    out = esc(line)
    out = out.sub(/\A(\$)/, '<span class="m">\1</span>')
    out = out.sub(/(#.*)\z/, '<span class="m">\1</span>')
    out
  end
  %(<pre class="diagram">#{lines.join("\n")}</pre>)
  end

  def render_diagram_block(block)
  out = esc(block.chomp)
  # Support markdown [label](href) inside diagrams (e.g. section cross-links)
  out = out.gsub(/\[([^\]]+)\]\(([^)]+)\)/) do
    %(<a href="#{Regexp.last_match(2)}">#{Regexp.last_match(1)}</a>)
  end
  out = out.gsub(/^([12]\.\s+[^\n(]+)(\([^)]+\))/) do
    cls = Regexp.last_match(1).start_with?("1.") ? "g" : "c"
    %(<span class="#{cls}">#{Regexp.last_match(1).rstrip}</span>  <span class="m">#{Regexp.last_match(2)}</span>)
  end
  %(<pre class="diagram">#{out}</pre>)
  end

  def build
    raw = File.read(SRC)
  meta = {}
  body_md = raw
  if raw.start_with?("---\n")
  _, fm, rest = raw.split(/^---\s*$/, 3)
  fm.each_line do |line|
    next unless line =~ /\A(\w+):\s*"?(.*?)"?\s*\z/
    meta[Regexp.last_match(1)] = Regexp.last_match(2)
  end
  body_md = rest.lstrip
  end

  # Parse body into blocks while collecting H2 sections for TOC
  toc = []
  html_parts = []
  in_section = false

  lines = body_md.lines.map(&:chomp)
  i = 0
  while i < lines.length
  line = lines[i]

  if line.strip.empty?
    i += 1
    next
  end

  # H2 section heading: ## 0x01 - Title {#s01}
  if line =~ /\A##\s+(0x\h+)\s+-\s+(.+?)\s+\{#([\w-]+)\}\s*\z/
    sec_id = Regexp.last_match(1)
    title = Regexp.last_match(2)
    anchor = Regexp.last_match(3)
    toc << [sec_id, title, anchor]
    html_parts << "    </section>" if in_section
    html_parts << %(    <section id="#{esc(anchor)}">)
    html_parts << %(      <h2><span class="rule">---[</span> #{esc(sec_id)} - #{esc(title)} <span class="rule">]---</span></h2>)
    in_section = true
    i += 1
    next
  end

  # H3 heading
  if line =~ /\A###\s+(.+)\z/
    html_parts << %(      <h3>#{render_inline(Regexp.last_match(1))}</h3>)
    i += 1
    next
  end

  # Widget directive: {{widget: src | tag_and_title | hint | height}}
  if line =~ /\A\{\{widget:\s*(.+?)\s*\|\s*(.+?)\s*\|\s*(.+?)\s*\|\s*(\d+)\s*\}\}\s*\z/
    src = Regexp.last_match(1)
    left = Regexp.last_match(2)
    right = Regexp.last_match(3)
    height = Regexp.last_match(4)
    left_html = left.sub(/\A(\[[^\]]+\])\s*/, '<span class="tag">\1</span> ')
    # Break out of .col for .widget-box, then reopen .col
    html_parts << (in_section ? "    </section>\n  </div>" : "  </div>")
    in_section = false
    html_parts << <<~HTML.chomp
        <div class="widget-box">
          <div class="widget-bar">
            <span>#{left_html}</span>
            <span>#{esc(right)}</span>
          </div>
          <iframe
            class="widget-frame"
            src="#{esc(src)}"
            title="#{esc(left)}"
            style="height: #{height}px;"
            loading="lazy"
          ></iframe>
        </div>

        <div class="col">
    HTML
    i += 1
    next
  end

  # Fenced code block
  if line =~ /\A```(\w*)\s*\z/
    lang = Regexp.last_match(1)
    buf = []
    i += 1
    while i < lines.length && lines[i] !~ /\A```\s*\z/
      buf << lines[i]
      i += 1
    end
    i += 1 # skip closing ```
    content = buf.join("\n")
    html_parts << case lang
                  when "ledger"  then render_ledger(content)
                  when "ruby"    then render_ruby_block(content)
                  when "shell"   then render_shell_block(content)
                  else                render_diagram_block(content)
                  end
    next
  end

  # Callout blockquote: > **[LABEL]** text
  if line.start_with?("> ")
    q_lines = []
    while i < lines.length && lines[i].start_with?("> ")
      q_lines << lines[i].sub(/\A>\s?/, "")
      i += 1
    end
    q_text = q_lines.join(" ")
    if q_text =~ /\A\*\*(\[[^\]]+\])\*\*\s+(.+)\z/
      html_parts << %(      <div class="note"><span class="label">#{esc(Regexp.last_match(1))}</span> #{render_inline(Regexp.last_match(2))}</div>)
    else
      html_parts << %(      <div class="note">#{render_inline(q_text)}</div>)
    end
    next
  end

  # Regular paragraph (collect consecutive plain lines)
  p_lines = []
  while i < lines.length && !lines[i].strip.empty? &&
        !lines[i].start_with?("##", "###", "```", "> ", "{{widget:")
    p_lines << lines[i]
    i += 1
  end
  html_parts << "      <p>#{render_inline(p_lines.join(' '))}</p>"
  end

  html_parts << "    </section>" if in_section

  toc_html = toc.map do |sec_id, title, anchor|
  %(        <li><a href="##{esc(anchor)}"><span class="sec-id">#{esc(sec_id)}</span>#{esc(title)}</a></li>)
  end.join("\n")

  banner_line = "  #{meta['banner']}"
  rule = "=" * [78, banner_line.length + 2].max

  html = <<~HTML
  <!DOCTYPE html>
  <html lang="en">
  <head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>#{esc(meta['title'])}</title>
  <style>
  :root {
    --bg: #0c0e0d;
    --panel: #121513;
    --border: #28302b;
    --border-hi: #3e4d43;
    --text: #d6ddd8;
    --muted: #7c8a80;
    --green: #5fd38d;
    --amber: #e5b567;
    --red: #e06c75;
    --cyan: #6cb6c2;
  }
  * { box-sizing: border-box; }
  html { scroll-behavior: smooth; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: "JetBrains Mono", "SF Mono", "Fira Code", "IBM Plex Mono", ui-monospace, Menlo, Consolas, monospace;
    font-size: 14.5px;
    line-height: 1.72;
    -webkit-font-smoothing: antialiased;
  }
  .wrap { max-width: 980px; margin: 0 auto; padding: 32px 20px 80px; }
  .col  { max-width: 78ch; margin: 0 auto; }

  .issue-header {
    border-top: 1px solid var(--border-hi);
    border-bottom: 1px solid var(--border-hi);
    padding: 18px 0 16px;
    margin-bottom: 36px;
  }
  .banner { margin: 0 0 14px; color: var(--green); font-size: 13px; line-height: 1.35; overflow-x: auto; }
  .meta-table { margin: 0; font-size: 13.5px; color: var(--muted); }
  .meta-table .k { color: var(--amber); }
  .meta-table .v { color: var(--text); }

  .toc { margin: 20px 0 0; padding-top: 14px; border-top: 1px dashed var(--border); list-style: none; padding-left: 0; }
  .toc li { margin: 2px 0; }
  .toc a { color: var(--text); text-decoration: none; }
  .toc a:hover { color: var(--green); text-decoration: underline; }
  .toc .sec-id { color: var(--green); margin-right: 8px; }

  section { margin-top: 52px; }
  h2 {
    font-size: 15px; font-weight: 700; color: var(--green);
    margin: 0 0 18px; letter-spacing: 0.02em;
    border-bottom: 1px solid var(--border); padding-bottom: 6px;
  }
  h2 .rule { color: var(--muted); font-weight: 400; }
  h3 { font-size: 14.5px; font-weight: 700; color: var(--amber); margin: 28px 0 8px; }

  p { margin: 0 0 16px; }
  strong { color: #eef3ef; font-weight: 700; }
  em { color: var(--amber); font-style: normal; }
  a { color: var(--green); text-decoration: none; }
  a:hover { text-decoration: underline; }
  code { background: var(--panel); border: 1px solid var(--border); padding: 1px 5px; color: var(--cyan); font-size: 0.94em; }

  pre.ledger, pre.diagram {
    background: var(--panel); border: 1px solid var(--border);
    padding: 14px 16px; margin: 16px 0 20px; overflow-x: auto;
    font-size: 13px; line-height: 1.55; color: var(--text);
  }
  pre.ledger { font-size: 13.5px; line-height: 1.6; }
  .g { color: var(--green); }
  .a { color: var(--amber); }
  .m { color: var(--muted); }
  .c { color: var(--cyan); }
  .r { color: var(--red); }

  .note { border-left: 2px solid var(--green); background: var(--panel); padding: 12px 16px; margin: 22px 0; color: var(--text); }
  .note .label { color: var(--green); font-weight: 700; }

  .widget-box { margin: 24px auto 28px; max-width: 78ch; border: 1px solid var(--border-hi); background: #0a0c0b; }
  .widget-bar {
    display: flex; justify-content: space-between; align-items: center;
    padding: 6px 12px; border-bottom: 1px solid var(--border);
    background: var(--panel); font-size: 12px; color: var(--muted);
  }
  .widget-bar .tag { color: var(--green); font-weight: 700; }
  .widget-frame { width: 100%; border: 0; display: block; background: #0c0e0d; }

  footer {
    max-width: 78ch; margin: 64px auto 0; padding-top: 16px;
    border-top: 1px solid var(--border-hi); font-size: 13px; color: var(--muted);
    display: flex; justify-content: space-between; flex-wrap: wrap; gap: 12px;
  }
  </style>
  </head>
  <body>
  <!-- Generated by docs/build.rb from docs/index.md — do not edit by hand -->
  <div class="wrap">
  <div class="col">
    <div class="issue-header">
  <pre class="banner">#{rule}
  #{esc(banner_line)}
  #{rule}</pre>
      <div class="meta-table">
        <div><span class="k">REPO   :</span> <span class="v"><a href="#{esc(meta['repo'])}">#{esc(meta['repo_label'])}</a></span></div>
        <div><span class="k">STACK  :</span> <span class="v">#{esc(meta['stack'])}</span></div>
      </div>
      <ul class="toc">
  #{toc_html}
      </ul>
    </div>

  #{html_parts.join("\n")}
  </div>

  <footer>
    <span>|=[ EOF ]=| &nbsp; <a href="#{esc(meta['repo'])}">#{esc(meta['repo_label'])}</a></span>
    <span>fuzzkit :: interactive notes</span>
  </footer>
  </div>
  </body>
  </html>
  HTML

    File.write(OUT, html)
    puts "Built #{OUT} (#{html.bytesize} bytes, #{toc.length} sections)"
  end
end

DocsBuilder.build if $PROGRAM_NAME == __FILE__
