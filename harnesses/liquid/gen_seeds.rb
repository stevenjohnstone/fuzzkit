# frozen_string_literal: true

# Seed generator for raw Liquid fuzzing (`harnesses/liquid`).

require "fileutils"

out_dir = ARGV[0] || "corpus-liquid-raw"
FileUtils.mkdir_p(out_dir)

seeds = [
  "Hello {{ str | upcase }}!",
  "{{- str | strip | escape | url_encode -}}",
  "{{ h.b.c | append: '!' | prepend: '[' }}",
  "{{ h['arr'][1] | plus: num | times: 2 | divided_by: 3 | round: 2 }}",
  "{{ flt | abs | ceil | floor | at_least: 1 | at_most: 10 }}",
  "{{ num | modulo: 5 | minus: neg }}",
  "{{ arr | compact | reverse | uniq | join: ', ' }}",
  "{{ items | sort: 'price' | map: 'name' | first }}",
  "{{ items | where: 'tag', 'x' | reject: 'price', 20 | size }}",
  "{{ items | find: 'tag', 'y' | default: 'none' }}",
  "{{ str | split: ' ' | slice: 1, 2 | join: '-' }}",
  "{{ str | replace: 'o', '0' | replace_first: 'l', '1' | replace_last: 'l', 'L' }}",
  "{{ str | remove: '<b>' | remove_first: '</b>' | strip_html | squish }}",
  "{{ str | base64_encode | base64_decode }}",
  "{{ str | base64_url_safe_encode | base64_url_safe_decode }}",
  "{{ date | date: '%Y-%m-%d %H:%M' }}",
  "{{ drop.title }}:{{ drop.count }}:{{ drop.nested.fallback }}",
  "{% if num > 10 and flag %}yes{% elsif nope or nil_val %}mid{% else %}no{% endif %}",
  "{% unless empty_str == blank %}nonblank{% endunless %}",
  "{% case num %}{% when 1, 2 %}low{% when 42 %}answer{% else %}other{% endcase %}",
  "{% for x in (1..5) limit:3 offset:1 reversed %}{{ forloop.index }}:{{ x }}{% if x == 3 %}{% break %}{% endif %}{% endfor %}",
  "{% for x in empty_arr %}never{% else %}empty{% endfor %}",
  "{% tablerow x in arr cols:2 limit:4 %}{{ tablerowloop.col }}:{{ x }}{% endtablerow %}",
  "{% assign a = str | downcase %}{% capture b %}{{ a }}-{{ num }}{% endcapture %}{{ b }}",
  "{% increment c %}{% increment c %}{% decrement c %}",
  "{% cycle 'g': 'a', 'b', 'c' %}{% cycle 'g': 'a', 'b', 'c' %}",
  "{% raw %}{{ not_parsed }} {% if %}{% endraw %}",
  "{% comment %}ignored {{ x }}{% endcomment %}{% # inline comment %}",
  "{% doc %}Documentation block{% enddoc %}ok",
  "{% liquid\n  assign x = 10\n  if x > 5\n    echo x | plus: 1\n  endif\n%}",
  "{% render 'p1', v: str %}{% render 'p2' %}{% render 'rec', depth: 'hi' %}",
  "{% include 'p1' %}",
  "{% for x in (1..3) %}{% ifchanged %}{{ x }}{% endifchanged %}{% endfor %}",
  "{{ nil_val | default: 'fallback', allow_false: true }}",
  "{{ str | truncate: 10, '..' | truncatewords: 2 }}"
].freeze

seeds.each_with_index do |seed, idx|
  File.binwrite(File.join(out_dir, format("seed_%03d.liquid", idx)), seed)
end

puts "Generated #{seeds.length} raw Liquid seeds in #{out_dir}"
