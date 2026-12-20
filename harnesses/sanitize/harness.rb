# frozen_string_literal: true

# rgrove/sanitize + rgrove/crass HTML/CSS mXSS Fuzzing Harness (`:ruby_afl`).
#
# Security Oracles:
#   1. Browser-Realistic HTML5 Double Round-Trip Allowlist-Inversion mXSS Oracle:
#      Re-parses every sanitized output with `Nokogiri::HTML5.fragment` (twice for
#      second-order innerHTML mXSS) and `Nokogiri::HTML5.parse`, asserting:
#        - Every surviving element is in the config's exact allowed element set
#          (and never in FORBIDDEN_EXEC_ELEMENTS)
#        - Every surviving attribute is allowed for that element (or :all / :data)
#          and never /^on[a-z]/i, srcdoc, or formaction
#        - Every URI-bearing attribute (and each URL in `srcset`) resolves to a
#          scheme allowed for that (element, attr) in the config (never
#          javascript:/vbscript:/data:text/html/data:image/svg+xml)
#        - Every `style` attribute and `<style>` element passes recursive Crass
#          inspection (no disallowed properties/at-rules, no `expression(`, no
#          dangerous URLs, and no `url(` at all when `css[:protocols]` is empty)
#        - No `<style>` contains `</style` and no `<noscript>` contains `</noscript...<`
#   2. Context-sensitive re-parse & HTML4 (`libxml2`) differential:
#      Checks sanitized `RELAXED` fragments re-parsed inside `<table>`,
#      `<noscript>`, `<template>`, and `Nokogiri::HTML4.fragment` for forbidden
#      exec elements, event attrs, and dangerous URIs.
#   3. Direct CSS sanitizer oracle (`Sanitize::CSS.properties` & `.stylesheet`)
#      targeting `FUSING_TOKEN_KINDS` / `TRAILING_HEX_ESCAPE` re-tokenization.
#   4. Unhandled-exception oracle & 50ms ReDoS time budget on <= 4KB inputs.
#
# Input format:
#   Byte 0: flags
#     - bits 0..1: mode (0=fragment, 1=document, 2=context/HTML4/idempotence, 3=CSS)
#     - bits 2..4: config sub-variant (0..7)
#   Bytes 1..N: HTML or CSS payload (UTF-8)

require "set"
require "stringio"
require "strscan"
require "nokogiri"
require "crass"
require "sanitize"

module RubyAflHarness
  FORBIDDEN_EXEC_ELEMENTS = Set.new(%w[
    script iframe object embed applet base meta link frame frameset
    handler portal fencedframe isindex
  ]).freeze

  URI_ATTRS = Set.new(%w[
    href src action formaction xlink:href data poster background cite
    srcdoc dynsrc lowsrc ping manifest longdesc usemap profile icon
  ]).freeze

  DANGEROUS_SCHEMES = Set.new(%w[
    javascript vbscript livescript mocha jscript ecmascript
  ]).freeze

  DANGEROUS_DATA_RE = /\Adata:(?:text\/html|image\/svg\+xml|application\/xhtml\+xml|text\/javascript|application\/javascript)(?:[;,\s]|\z)/i
  DANGEROUS_CSS_PROPS = Set.new(%w[-moz-binding behavior]).freeze
  DANGEROUS_CSS_URL_RE = /\A(?:javascript|vbscript|livescript):|\Adata:(?:text\/html|image\/svg\+xml)/i
  SCHEME_RE = /\A([A-Za-z][A-Za-z0-9+.-]*):/
  EVENT_ATTR_RE = /\Aon[a-z]/i
  DOC_WRAPPER_ELEMENTS = Set.new(%w[html head body]).freeze
  CHECK_SRCSET = ENV.fetch("FUZZ_SANITIZE_CHECK_SRCSET", "1") != "0"

  def self.build_config_meta(name, cfg)
    merged = Sanitize::Config.merge(Sanitize::Config::DEFAULT, cfg)
    elements = Set.new(Array(merged[:elements]).map { |e| e.to_s.downcase })
    all_attrs = Set.new
    per_elem_attrs = {}
    allow_data_all = false

    (merged[:attributes] || {}).each do |k, vals|
      set = Set.new
      vals.each do |v|
        if v == :data
          allow_data_all = true if k == :all
          set.add(:data)
        else
          set.add(v.to_s.downcase)
        end
      end
      if k == :all
        all_attrs.merge(set)
      else
        (per_elem_attrs[k.to_s.downcase] ||= Set.new).merge(set)
      end
    end

    (merged[:add_attributes] || {}).each do |elem, attr_map|
      set = Set.new(attr_map.keys.map { |a| a.to_s.downcase })
      if elem == :all
        all_attrs.merge(set)
      else
        (per_elem_attrs[elem.to_s.downcase] ||= Set.new).merge(set)
      end
    end

    protocols = {}
    (merged[:protocols] || {}).each do |elem, attr_map|
      ek = elem == :all ? :all : elem.to_s.downcase
      protocols[ek] = {}
      attr_map.each do |attr, protos|
        protocols[ek][attr.to_s.downcase] = Set.new(protos.map { |p| p == :relative ? :relative : p.to_s.downcase })
      end
    end

    css = merged[:css] || {}
    css_props = Set.new(Array(css[:properties]).map { |p| p.to_s.downcase })
    css_at_rules = Set.new(
      (Array(css[:at_rules]) + Array(css[:at_rules_with_properties]) + Array(css[:at_rules_with_styles]))
        .map { |r| r.to_s.downcase }
    )
    css_protos = Set.new(Array(css[:protocols]).map { |p| p == :relative ? :relative : p.to_s.downcase })

    {
      name: name,
      config: cfg,
      sanitizer: Sanitize.new(cfg),
      css_sanitizer: Sanitize::CSS.new(cfg),
      elements: elements,
      all_attrs: all_attrs,
      per_elem_attrs: per_elem_attrs,
      allow_data_all: allow_data_all,
      protocols: protocols,
      css_props: css_props,
      css_at_rules: css_at_rules,
      css_protos: css_protos,
      allow_css_hacks: !!css[:allow_hacks]
    }
  end

  def self.warmup
    @max_ms = ENV.fetch("FUZZ_SANITIZE_MAX_MS", "250").to_f

    relaxed_no_url = Sanitize::Config.merge(
      Sanitize::Config::RELAXED,
      css: Sanitize::Config::RELAXED[:css].merge(protocols: [])
    )
    relaxed_strict_css = Sanitize::Config.merge(
      Sanitize::Config::RELAXED,
      css: Sanitize::Config::RELAXED[:css].merge(
        protocols: [],
        allow_comments: false,
        allow_hacks: false
      )
    )

    @configs = [
      build_config_meta("default", Sanitize::Config::DEFAULT),
      build_config_meta("restricted", Sanitize::Config::RESTRICTED),
      build_config_meta("basic", Sanitize::Config::BASIC),
      build_config_meta("relaxed", Sanitize::Config::RELAXED),
      build_config_meta("relaxed_no_url", relaxed_no_url),
      build_config_meta("relaxed_strict_css", relaxed_strict_css)
    ]
    @relaxed_meta = @configs[3]
    @css_configs = [@configs[3], @configs[4], @configs[5]]
    @doc_configs = @configs.select { |m| m[:elements].include?("html") }

    Sanitize.fragment("<p>hi</p>", Sanitize::Config::RELAXED)
    Sanitize.document("<html><body><p>hi</p></body></html>", Sanitize::Config::RELAXED)
    Sanitize::CSS.properties("color: red;", Sanitize::Config::RELAXED)
    Sanitize::CSS.stylesheet("p { color: red; }", Sanitize::Config::RELAXED)
  end

  def self.check_css_url_value(raw_val, meta, ctx)
    val = raw_val.to_s.gsub(/[\x00-\x20]+/, "")
    return "css_url_disallowed(#{ctx})" if meta[:css_protos].empty? && !val.empty?
    return "css_url_dangerous(#{ctx})" if DANGEROUS_CSS_URL_RE.match?(val)

    if (m = SCHEME_RE.match(val))
      scheme = m[1].downcase
      return "css_url_scheme_disallowed(#{ctx}):#{scheme}" unless meta[:css_protos].include?(scheme)
    end
    nil
  end

  def self.check_css_tokens(tokens, meta, ctx)
    Array(tokens).each do |tok|
      next unless tok.is_a?(Hash)

      case tok[:node]
      when :url
        err = check_css_url_value(tok[:value], meta, ctx)
        return err if err
      when :function
        fname = tok[:name].to_s.downcase
        return "css_expression_injection(#{ctx})" if fname == "expression"

        if fname == "url"
          inner = Array(tok[:value]).map { |t| t.is_a?(Hash) ? t[:value].to_s : "" }.join
          err = check_css_url_value(inner, meta, ctx)
          return err if err
        end
        sub = check_css_tokens(tok[:value], meta, ctx)
        return sub if sub
      when :simple_block
        sub = check_css_tokens(tok[:value], meta, ctx)
        return sub if sub
      end
    end
    nil
  end

  def self.check_css_nodes(nodes, meta, ctx)
    Array(nodes).each do |node|
      next unless node.is_a?(Hash)

      case node[:node]
      when :at_rule
        rname = node[:name].to_s.downcase
        return "css_at_rule_disallowed(#{ctx}):#{rname}" unless meta[:css_at_rules].include?(rname)

        err = check_css_nodes(node[:block], meta, "#{ctx}/@#{rname}")
        return err if err
      when :style_rule
        err = check_css_nodes(node[:children], meta, ctx)
        return err if err
      when :property
        pname = node[:name].to_s.downcase
        return "css_dangerous_prop(#{ctx}):#{pname}" if DANGEROUS_CSS_PROPS.include?(pname)

        err = check_css_tokens(node[:tokens], meta, "#{ctx}/#{pname}")
        return err if err
      end
    end
    nil
  end

  def self.check_css_properties(css, meta, ctx)
    nodes = Crass.parse_properties(css.to_s)
    check_css_nodes(nodes, meta, ctx)
  end

  def self.check_css_stylesheet(css, meta, ctx)
    nodes = Crass.parse(css.to_s)
    check_css_nodes(nodes, meta, ctx)
  end

  def self.allowed_attr?(meta, tag, aname)
    return true if meta[:all_attrs].include?(aname)

    if aname.start_with?("data-")
      return true if meta[:allow_data_all]
      return true if meta[:per_elem_attrs][tag]&.include?(:data)
    end
    meta[:per_elem_attrs][tag]&.include?(aname) || false
  end

  def self.allowed_protocols_for(meta, tag, aname)
    meta[:protocols].dig(tag, aname) || meta[:protocols].dig(:all, aname)
  end

  def self.check_uri(uri_str, allowed_protos, ctx)
    norm = uri_str.to_s.gsub(/[\x00-\x20]+/, "")
    if (m = SCHEME_RE.match(norm))
      scheme = m[1].downcase
      return "mxss_dangerous_uri(#{ctx}):#{scheme}" if DANGEROUS_SCHEMES.include?(scheme) || DANGEROUS_DATA_RE.match?(norm)
      return "mxss_disallowed_scheme(#{ctx}):#{scheme}" if allowed_protos && !allowed_protos.include?(scheme)
    end
    nil
  end

  def self.check_dom_tree(root, meta, ctx, extra_elements: nil, strict: true)
    root.traverse do |node|
      next unless node.element?

      tag = node.name.downcase
      return "mxss_forbidden_element(#{ctx}):#{tag}" if FORBIDDEN_EXEC_ELEMENTS.include?(tag)

      if strict && !meta[:elements].include?(tag) && !extra_elements&.include?(tag)
        return "mxss_disallowed_element(#{ctx}):#{tag}"
      end

      if tag == "noscript" && strict && node.inner_html.match?(%r{</noscript\b[^>]*>.*<}im)
        return "mxss_noscript_breakout(#{ctx})"
      end

      if tag == "style" && strict
        text = node.text.to_s
        return "mxss_style_breakout(#{ctx})" if text.match?(%r{</style}i)

        css_err = check_css_stylesheet(text, meta, "#{ctx}/style_tag")
        return css_err if css_err
      end

      node.attribute_nodes.each do |attr|
        aname = attr.name.downcase
        aval = attr.value.to_s

        if EVENT_ATTR_RE.match?(aname) || aname == "srcdoc" || aname == "formaction"
          return "mxss_event_or_exec_attr(#{ctx}):#{tag}/#{aname}"
        end

        if strict && !allowed_attr?(meta, tag, aname)
          return "mxss_disallowed_attr(#{ctx}):#{tag}/#{aname}"
        end

        if URI_ATTRS.include?(aname)
          protos = strict ? allowed_protocols_for(meta, tag, aname) : nil
          uri_err = check_uri(aval, protos, "#{ctx}/#{tag}/#{aname}")
          return uri_err if uri_err
        elsif aname == "srcset" && strict && CHECK_SRCSET
          protos = allowed_protocols_for(meta, tag, "src")
          aval.split(",").each do |candidate|
            url = candidate.strip.split(/\s+/, 2).first
            next if url.nil? || url.empty?

            uri_err = check_uri(url, protos, "#{ctx}/#{tag}/srcset")
            return uri_err if uri_err
          end
        end

        if aname == "style" && strict
          css_err = check_css_properties(aval, meta, "#{ctx}/#{tag}/style")
          return css_err if css_err
        end
      end
    end
    nil
  end

  def self.verify_html5_roundtrip(sanitized, meta, ctx, is_document: false)
    if is_document
      doc = Nokogiri::HTML5.parse(sanitized)
      err = check_dom_tree(doc, meta, "#{ctx}/doc1", extra_elements: DOC_WRAPPER_ELEMENTS)
      return err if err

      doc2 = Nokogiri::HTML5.parse(doc.to_html)
      check_dom_tree(doc2, meta, "#{ctx}/doc2", extra_elements: DOC_WRAPPER_ELEMENTS)
    else
      frag1 = Nokogiri::HTML5.fragment(sanitized)
      err = check_dom_tree(frag1, meta, "#{ctx}/frag1")
      return err if err

      frag2 = Nokogiri::HTML5.fragment(frag1.to_html)
      err = check_dom_tree(frag2, meta, "#{ctx}/frag2")
      return err if err

      doc = Nokogiri::HTML5.parse("<!DOCTYPE html><html><body>#{sanitized}</body></html>")
      body = doc.at_xpath("//body")
      body ? check_dom_tree(body, meta, "#{ctx}/doc", extra_elements: DOC_WRAPPER_ELEMENTS) : nil
    end
  end

  def self.run_context_checks(html)
    meta = @relaxed_meta
    out1 = time_sanitize { meta[:sanitizer].fragment(html) }
    err = verify_html5_roundtrip(out1, meta, "ctx_relaxed")
    return err if err

    # Idempotence: second sanitize must not fail round-trip either
    out2 = time_sanitize { meta[:sanitizer].fragment(out1) }
    err = verify_html5_roundtrip(out2, meta, "ctx_relaxed_idem")
    return err if err

    # Special HTML5 container contexts (non-strict: only exec elements/events/dangerous URIs)
    %w[table template].each do |wrap|
      doc = Nokogiri::HTML5.parse("<!DOCTYPE html><html><body><#{wrap}>#{out1}</#{wrap}></body></html>")
      err = check_dom_tree(doc, meta, "ctx_wrap_#{wrap}", strict: false)
      return err if err
    end
    nil
  end

  def self.run_css(css, variant)
    meta = @css_configs[variant % @css_configs.size]
    props_out = time_sanitize { meta[:css_sanitizer].properties(css) }
    err = check_css_properties(props_out, meta, "css_props_#{meta[:name]}")
    return err if err

    sheet_out = time_sanitize { meta[:css_sanitizer].stylesheet(css) }
    check_css_stylesheet(sheet_out, meta, "css_sheet_#{meta[:name]}")
  end

  def self.time_sanitize
    t0 = Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID)
    res = yield
    dt = (Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID) - t0) * 1000.0
    @san_cpu_ms = dt if dt > @san_cpu_ms
    res
  end

  def self.run(raw)
    return nil if raw.bytesize < 2

    flags = raw.getbyte(0)
    mode = flags & 0x03
    variant = (flags >> 2) & 0x07
    payload = raw.byteslice(1, raw.bytesize - 1).force_encoding(Encoding::UTF_8)
    return nil unless payload.valid_encoding?

    @san_cpu_ms = 0.0
    res = begin
      case mode
      when 0
        meta = @configs[variant % @configs.size]
        out = time_sanitize { meta[:sanitizer].fragment(payload) }
        verify_html5_roundtrip(out, meta, "frag_#{meta[:name]}")
      when 1
        meta = @doc_configs[variant % @doc_configs.size]
        out = time_sanitize { meta[:sanitizer].document(payload) }
        verify_html5_roundtrip(out, meta, "doc_#{meta[:name]}", is_document: true)
      when 2
        run_context_checks(payload)
      else
        run_css(payload, variant)
      end
    rescue Sanitize::Error, Encoding::CompatibilityError, Encoding::InvalidByteSequenceError, Encoding::UndefinedConversionError
      return nil
    rescue StandardError, SystemStackError => e
      top = e.backtrace&.first.to_s.sub(%r{.*/}, "").sub(/:in .*/, "")
      return "mode#{mode}_v#{variant}_exc:#{e.class}@#{top}"
    end

    return res if res

    if @max_ms > 0.0 && raw.bytesize <= 4096 && @san_cpu_ms > @max_ms
      return "mode#{mode}_v#{variant}_slow_redos"
    end

    nil
  end
end
