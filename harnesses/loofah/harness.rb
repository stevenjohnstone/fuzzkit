# frozen_string_literal: true

# flavorjones/loofah + rails/rails-html-sanitizer + rgrove/crass Fuzzing Harness (`:ruby_afl`).
#
# Security Oracles:
#   1. Browser-Realistic HTML5 Double Round-Trip Allowlist-Inversion mXSS Oracle:
#      Re-parses every sanitized output with `Nokogiri::HTML5.fragment` (libgumbo,
#      twice for second-order innerHTML mXSS) and `Nokogiri::HTML5.document`, asserting:
#        - Every surviving element is in the sanitizer's exact allowed element set
#          (and never in FORBIDDEN_EXEC_ELEMENTS)
#        - Every surviving attribute is in the allowed attribute set (and never /^on[a-z]/i,
#          srcdoc, or formaction)
#        - Every URI-bearing attribute's browser-normalized scheme is in ALLOWED_PROTOCOLS
#          (never javascript:/vbscript:/data:text/html/data:image/svg+xml)
#        - Every `style` attribute is free of javascript:/vbscript:/expression(/-moz-binding/behavior:/@import
#        - No `<noscript>` contains a premature `</noscript` followed by `<` (scripting=true browser quirk)
#        - `FullSanitizer` leaves zero element nodes
#   2. Direct CSS sanitizer oracle (`Loofah::HTML5::Scrub.scrub_css` + `Crass.parse`)
#   3. Unhandled-exception oracle & 50ms ReDoS time budget on <= 4KB inputs.
#
# Input format:
#   Byte 0: flags
#     - bits 0..1: mode
#         0 = Loofah.html5_fragment / html5_document
#         1 = Loofah.html4_fragment (HTML4 sanitize -> HTML5 browser re-parse mXSS)
#         2 = Rails::HTML5 / HTML4 SafeListSanitizer, FullSanitizer, LinkSanitizer
#         3 = Loofah::HTML5::Scrub.scrub_css + Crass.parse
#     - bits 2..4: scrubber / sanitizer sub-variant (0..7)
#   Bytes 1..N: HTML or CSS payload

require "set"
require "stringio"
require "strscan"
require "nokogiri"
require "crass"
require "loofah"
require "rails-html-sanitizer"

module RubyAflHarness
  FORBIDDEN_EXEC_ELEMENTS = Set.new(%w[
    script iframe object embed applet base meta link frame frameset
    handler portal fencedframe isindex
  ]).freeze

  URI_ATTRS = (
    Loofah::HTML5::SafeList::ATTR_VAL_IS_URI +
    Set.new(%w[href src action formaction xlink:href data poster background cite srcdoc dynsrc lowsrc ping manifest])
  ).freeze

  DANGEROUS_SCHEMES = Set.new(%w[
    javascript vbscript livescript mocha jscript ecmascript
  ]).freeze

  DANGEROUS_DATA_RE = /\Adata:(?:text\/html|image\/svg\+xml|application\/xhtml\+xml|text\/javascript|application\/javascript)(?:[;,\s]|\z)/i
  DANGEROUS_CSS_PROPS = Set.new(%w[-moz-binding behavior]).freeze
  DANGEROUS_CSS_URL_RE = /\A(?:javascript|vbscript|livescript):|\Adata:(?:text\/html|image\/svg\+xml)/i
  SCHEME_RE = /\A([A-Za-z][A-Za-z0-9+.-]*):/
  EVENT_ATTR_RE = /\Aon[a-z]/i

  LOOFAH_SCRUBBERS = %i[prune strip whitewash escape nofollow noopener targetblank unprintable].freeze

  def self.warmup
    @max_ms = ENV.fetch("FUZZ_LOOFAH_MAX_MS", "50").to_f
    @loofah_allowed_elements = Loofah::HTML5::SafeList::ALLOWED_ELEMENTS
    @loofah_allowed_attrs = Loofah::HTML5::SafeList::ALLOWED_ATTRIBUTES
    @allowed_protocols = Loofah::HTML5::SafeList::ALLOWED_PROTOCOLS

    @rails5_safe = Rails::HTML5::SafeListSanitizer.new
    @rails4_safe = Rails::HTML4::SafeListSanitizer.new
    @rails5_full = Rails::HTML5::FullSanitizer.new
    @rails5_link = Rails::HTML5::LinkSanitizer.new

    @rails_allowed_tags = @rails5_safe.class.allowed_tags.map(&:downcase).to_set
    @rails_allowed_attrs = @rails5_safe.class.allowed_attributes.map(&:downcase).to_set
    @mxss_custom_tags = (@rails_allowed_tags + %w[svg math mtext style template table tbody tr td select option]).freeze

    # Warm up Nokogiri HTML4/HTML5, Loofah, Crass, and Rails sanitizers
    Loofah.html5_fragment("<p>hi</p>").scrub!(:prune).to_s
    Loofah.html4_fragment("<p>hi</p>").scrub!(:prune).to_s
    @rails5_safe.sanitize("<a href='https://example.com'>ok</a>")
    Loofah::HTML5::Scrub.scrub_css("color: red;")
  end

  def self.check_css_tokens(tokens, ctx)
    Array(tokens).each do |tok|
      next unless tok.is_a?(Hash)

      case tok[:node]
      when :url
        val = tok[:value].to_s.gsub(/[\x00-\x20]+/, "")
        return "css_url_injection(#{ctx}): #{val[0, 100].inspect}" if DANGEROUS_CSS_URL_RE.match?(val)
      when :function
        fname = tok[:name].to_s.downcase
        return "css_expression_injection(#{ctx}): #{fname}" if fname == "expression"

        if fname == "url"
          inner = Array(tok[:value]).map { |t| t.is_a?(Hash) ? t[:value].to_s : "" }.join.gsub(/[\x00-\x20]+/, "")
          return "css_url_injection(#{ctx}): #{inner[0, 100].inspect}" if DANGEROUS_CSS_URL_RE.match?(inner)
        end
        sub = check_css_tokens(tok[:value], ctx)
        return sub if sub
      when :simple_block
        sub = check_css_tokens(tok[:value], ctx)
        return sub if sub
      end
    end
    nil
  end

  def self.check_css_value(css, ctx)
    props = Crass.parse_properties(css.to_s)
    props.each do |prop|
      next unless prop.is_a?(Hash)

      if prop[:node] == :at_rule && prop[:name].to_s.downcase == "import"
        return "css_at_import(#{ctx}): #{css.to_s[0, 100].inspect}"
      end
      next unless prop[:node] == :property

      pname = prop[:name].to_s.downcase
      return "css_dangerous_prop(#{ctx}): #{pname}" if DANGEROUS_CSS_PROPS.include?(pname)

      tok_err = check_css_tokens(prop[:tokens], "#{ctx}/#{pname}")
      return tok_err if tok_err
    end
    nil
  end

  def self.check_dom_tree(root, allowed_elements, allowed_attrs, ctx)
    root.traverse do |node|
      next unless node.element?

      tag = node.name.downcase
      if FORBIDDEN_EXEC_ELEMENTS.include?(tag)
        return "mxss_forbidden_element(#{ctx}): <#{tag}> in #{root.to_html[0, 120].inspect}"
      end
      if allowed_elements && !allowed_elements.include?(tag)
        return "mxss_disallowed_element(#{ctx}): <#{tag}> in #{root.to_html[0, 120].inspect}"
      end

      # Browser scripting=true <noscript> quirk: premature </noscript inside serialized inner HTML
      if tag == "noscript"
        inner = node.inner_html
        if inner.match?(%r{</noscript\b[^>]*>.*<}im)
          return "mxss_noscript_breakout(#{ctx}): #{node.to_html[0, 120].inspect}"
        end
      end

      node.attribute_nodes.each do |attr|
        aname = attr.name.downcase
        aval = attr.value.to_s

        if EVENT_ATTR_RE.match?(aname) || aname == "srcdoc" || aname == "formaction"
          return "mxss_event_or_exec_attr(#{ctx}): <#{tag} #{aname}=#{aval[0, 60].inspect}>"
        end
        if allowed_attrs && !allowed_attrs.include?(aname) && !aname.start_with?("data-") && !aname.start_with?("aria-")
          return "mxss_disallowed_attr(#{ctx}): <#{tag} #{aname}=#{aval[0, 60].inspect}>"
        end

        if URI_ATTRS.include?(aname)
          # Strip browser-ignored ASCII control chars & whitespace
          norm_uri = aval.gsub(/[\x00-\x20]+/, "")
          if (m = SCHEME_RE.match(norm_uri))
            scheme = m[1].downcase
            if DANGEROUS_SCHEMES.include?(scheme) || DANGEROUS_DATA_RE.match?(norm_uri) || !@allowed_protocols.include?(scheme)
              return "mxss_dangerous_uri(#{ctx}): <#{tag} #{aname}=#{aval[0, 80].inspect}>"
            end
          end
        end

        if aname == "style"
          css_err = check_css_value(aval, "#{ctx}/style")
          return css_err if css_err
        end
      end
    end
    nil
  end

  def self.verify_html5_roundtrip(sanitized, allowed_elements, allowed_attrs, ctx)
    # Pass 1: HTML5 fragment re-parse (libgumbo)
    frag1 = Nokogiri::HTML5.fragment(sanitized)
    err = check_dom_tree(frag1, allowed_elements, allowed_attrs, "#{ctx}/frag1")
    return err if err

    # Pass 2: Second-order innerHTML round-trip (catches double-serialization mXSS)
    frag2 = Nokogiri::HTML5.fragment(frag1.to_html)
    err = check_dom_tree(frag2, allowed_elements, allowed_attrs, "#{ctx}/frag2")
    return err if err

    # Pass 3: Full document context (catches <base>/<meta>/<frameset>/<body> quirks)
    doc = Nokogiri::HTML5.parse("<!DOCTYPE html><html><body>#{sanitized}</body></html>")
    body = doc.at_xpath("//body")
    if body
      doc_allowed = allowed_elements ? (allowed_elements + Set.new(["body"])) : nil
      err = check_dom_tree(body, doc_allowed, allowed_attrs, "#{ctx}/doc")
      return err if err
    end
    nil
  end

  def self.run_loofah_html5(html, variant)
    scrubber = LOOFAH_SCRUBBERS[variant % LOOFAH_SCRUBBERS.size]
    out = Loofah.html5_fragment(html).scrub!(scrubber).to_s
    if %i[prune strip whitewash].include?(scrubber)
      allowed_attrs = scrubber == :whitewash ? Set.new : @loofah_allowed_attrs
      verify_html5_roundtrip(out, @loofah_allowed_elements, allowed_attrs, "loofah5_#{scrubber}")
    end
  end

  def self.run_loofah_html4(html, variant)
    scrubber = LOOFAH_SCRUBBERS[variant % LOOFAH_SCRUBBERS.size]
    out = Loofah.html4_fragment(html).scrub!(scrubber).to_s
    if %i[prune strip whitewash].include?(scrubber)
      allowed_attrs = scrubber == :whitewash ? Set.new : @loofah_allowed_attrs
      verify_html5_roundtrip(out, @loofah_allowed_elements, allowed_attrs, "loofah4_#{scrubber}")
    end
  end

  def self.run_rails_sanitizer(html, variant)
    case variant % 5
    when 0
      out = @rails5_safe.sanitize(html)
      verify_html5_roundtrip(out, @rails_allowed_tags, @rails_allowed_attrs, "rails5_safelist")
    when 1
      out = @rails4_safe.sanitize(html)
      verify_html5_roundtrip(out, @rails_allowed_tags, @rails_allowed_attrs, "rails4_safelist")
    when 2
      out = @rails5_full.sanitize(html)
      # FullSanitizer must leave ZERO element nodes on HTML5 re-parse
      verify_html5_roundtrip(out, Set.new, Set.new, "rails5_full")
    when 3
      out = @rails5_safe.sanitize(html, tags: @mxss_custom_tags)
      verify_html5_roundtrip(out, @mxss_custom_tags, @rails_allowed_attrs, "rails5_custom_mxss")
    else
      @rails5_link.sanitize(html)
      nil
    end
  end

  def self.run_css(css)
    Crass.parse(css)
    scrubbed = Loofah::HTML5::Scrub.scrub_css(css)
    check_css_value(scrubbed, "scrub_css")
  end

  def self.run(raw)
    return nil if raw.bytesize < 2

    flags = raw.getbyte(0)
    mode = flags & 0x03
    variant = (flags >> 2) & 0x07
    payload = raw.byteslice(1, raw.bytesize - 1).force_encoding(Encoding::UTF_8)
    return nil unless payload.valid_encoding?

    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    res = begin
      case mode
      when 0
        run_loofah_html5(payload, variant)
      when 1
        run_loofah_html4(payload, variant)
      when 2
        run_rails_sanitizer(payload, variant)
      else
        run_css(payload)
      end
    rescue Encoding::CompatibilityError, Encoding::InvalidByteSequenceError, Encoding::UndefinedConversionError
      return nil
    rescue StandardError, SystemStackError => e
      return "mode#{mode}_v#{variant}_unexpected_exception: #{e.class}: #{e.message} (#{e.backtrace&.first})"
    end
    elapsed_ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000.0

    return res if res

    if @max_ms > 0.0 && raw.bytesize <= 4096 && elapsed_ms > @max_ms
      return format("mode%d_v%d_slow_redos: %.1fms on %dB input", mode, variant, elapsed_ms, raw.bytesize)
    end

    nil
  end
end
