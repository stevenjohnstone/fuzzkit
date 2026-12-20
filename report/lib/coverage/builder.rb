# frozen_string_literal: true

require "fileutils"
require "json"
require "open3"
require "rbconfig"
require_relative "manifest"

module RubyFuzz
  module Coverage
    # Builds coverage binaries per (source, target) pair and emits their
    # `<binary>.manifest.json` so replay and llvm-cov stay shape-agnostic.
    module Builder
      MRUBY_IGNORE_REGEX = '(^|/)(harnesses|triage|runtime|test/fuzz|targets/gen|lib/prism|mruby-build-coverage/prism)/|^build/'
      RUBY_IGNORE_REGEX = '(^|/)(harnesses|triage|runtime|test/fuzz|targets/gen|cruby-build-coverage[^/]*)/|^/usr/'
      PRISM_IGNORE_REGEX = '(^|/)(harnesses|triage|runtime|test/fuzz|targets/gen)/'

      def self.find_exe(name)
        ENV.fetch("PATH", "").split(File::PATH_SEPARATOR).each do |dir|
          next if dir.empty?

          cand = File.join(dir, name)
          return cand if File.file?(cand) && File.executable?(cand)
        end
        nil
      end

      def self.smoke_check(bin_path, work_dir:)
        return false unless File.file?(bin_path) && File.size(bin_path).positive?

        smoke_prof = File.join(work_dir, "smoke.profraw")
        smoke_data = File.join(work_dir, "smoke.profdata")
        FileUtils.rm_f([smoke_prof, smoke_data])
        ok = false
        out, err, st = Open3.capture3({ "LLVM_PROFILE_FILE" => smoke_prof }, bin_path, File::NULL)
        if !st.success?
          warn "[coverage] smoke_check: #{bin_path} exited #{st.exitstatus || st.termsig}: #{(err + out).lines.last(8).join.strip}"
        elsif !File.file?(smoke_prof) || !File.size(smoke_prof).positive?
          warn "[coverage] smoke_check: #{bin_path} did not emit #{smoke_prof}"
        else
          out2, err2, st2 = Open3.capture3("llvm-profdata", "merge", "-sparse", smoke_prof, "-o", smoke_data)
          if !st2.success?
            warn "[coverage] smoke_check: llvm-profdata merge failed: #{(err2 + out2).strip}"
          else
            out3, err3, st3 = Open3.capture3("llvm-cov", "export", bin_path, "-instr-profile=#{smoke_data}", "--summary-only")
            if !st3.success?
              warn "[coverage] smoke_check: llvm-cov export failed: #{(err3 + out3).strip}"
            else
              ok = true
            end
          end
        end
        FileUtils.rm_f([smoke_prof, smoke_data])
        ok
      end

      def self.newer_than?(paths, ref_path, repo_root:)
        return true unless File.exist?(ref_path)

        ref_mtime = File.mtime(ref_path)
        paths.any? do |p|
          abs = File.expand_path(p, repo_root)
          next false unless File.exist?(abs)

          if File.directory?(abs)
            Dir.glob(File.join(abs, "**", "*")).any? { |f| File.file?(f) && File.mtime(f) > ref_mtime }
          else
            File.mtime(abs) > ref_mtime
          end
        end
      end

      def self.watch_paths_for(pair)
        skind = pair["source_kind"].to_s
        shape = pair["shape"].to_s
        src_root = pair["source_path"].to_s
        gen_dir = pair["gen_dir"].to_s
        case skind
        when "mruby"
          [File.join(src_root, "src"), File.join(src_root, "include"), File.join(src_root, "mrbgems"), "harnesses/mruby"]
        when "ruby"
          case shape
          when "ruby_afl"        then %w[harnesses/ruby_afl harnesses/common tools/ruby_afl_instrument.rb]
          else                        %w[harnesses/cruby patches/cruby]
          end
        else
          [File.join(src_root, "src"), File.join(src_root, "include"), gen_dir, "harnesses/prism"].reject(&:empty?)
        end
      end

      def self.find_ruby_afl_fuzzer(topo_json, pair)
        return nil unless topo_json && File.file?(topo_json)

        topo = JSON.parse(File.read(topo_json, encoding: "UTF-8"))
        fuzzers = topo["fuzzers"] || {}
        pair_fset = Array(pair["fuzzers"]).map(&:to_s).each_with_object({}) { |n, h| h[n] = true }
        # Preserve topology fuzzer declaration order while scoping to this pair.
        fuzzers.each do |fname, fs|
          return fs if pair_fset[fname.to_s] && fs.is_a?(Hash) && fs["shape"].to_s == "ruby_afl"
        end
        fuzzers.values.find { |f| f.is_a?(Hash) && f["shape"].to_s == "ruby_afl" }
      rescue SystemCallError, IOError, JSON::ParserError
        nil
      end

      def self.ensure_built(pair:, pair_work:, build_root:, repo_root:, topo_json:, tmp_bin:, work_dir:, build_jobs:, on_rebuild: nil)
        pid = pair["id"].to_s
        label = pair["label"].to_s
        abs_build_root = File.expand_path(build_root, repo_root)
        cov_bin = File.join(abs_build_root, "fuzz.coverage.#{pid}")
        stamp_file = File.join(abs_build_root, ".fuzz.coverage.#{pid}.stamp")
        build_key = pair["build_key"].to_s
        watch_paths = watch_paths_for(pair)

        need_build = if !File.file?(stamp_file) || File.read(stamp_file, encoding: "UTF-8") != build_key
                       true
                     elsif !File.file?(cov_bin) || File.size(cov_bin).zero?
                       true
                     elsif newer_than?(watch_paths, cov_bin, repo_root: repo_root)
                       true
                     elsif !smoke_check(cov_bin, work_dir: work_dir)
                       puts "Existing #{cov_bin} failed smoke check; rebuilding..."
                       true
                     else
                       false
                     end

        if need_build
          pair = on_rebuild.call(pair) || pair if on_rebuild
          FileUtils.rm_f(tmp_bin)
          build_binary!(
            pair: pair,
            pair_work: pair_work,
            build_root: abs_build_root,
            repo_root: repo_root,
            topo_json: topo_json,
            tmp_bin: tmp_bin,
            build_jobs: build_jobs
          )
          unless smoke_check(tmp_bin, work_dir: work_dir)
            abort "Error: newly built coverage binary for #{label} failed smoke check."
          end
          FileUtils.mv(tmp_bin, cov_bin, force: true)
          if File.file?("#{tmp_bin}.objects.json")
            FileUtils.mv("#{tmp_bin}.objects.json", "#{cov_bin}.objects.json", force: true)
          end
          File.write(stamp_file, build_key)
        else
          puts "Using existing coverage binary for #{label} (#{cov_bin})..."
        end

        manifest = build_manifest(
          pair: pair,
          cov_bin: cov_bin,
          build_root: abs_build_root,
          repo_root: repo_root,
          topo_json: topo_json,
          watch_paths: watch_paths
        )
        manifest.write!(Manifest.path_for(cov_bin))
        [cov_bin, manifest, pair]
      end

      def self.run_checked!(env, *cmd)
        return if system(env, *cmd)

        rc = $?.respond_to?(:exitstatus) && $?.exitstatus ? $?.exitstatus : 1
        warn "Command failed (exit #{rc}): #{cmd.join(' ')}"
        exit(rc)
      end

      def self.build_binary!(pair:, pair_work:, build_root:, repo_root:, topo_json:, tmp_bin:, build_jobs:)
        skind = pair["source_kind"].to_s
        shape = pair["shape"].to_s
        mode = pair["mode"].to_s
        label = pair["label"].to_s
        src_root = pair["source_path"].to_s
        gen_dir = pair["gen_dir"].to_s
        p_flags = Array(pair["compile_flags"]).map(&:to_s)

        case skind
        when "mruby"
          puts "Building mruby coverage binary for #{label}..."
          run_checked!(
            {},
            File.join(repo_root, "harnesses/mruby/build_mruby.sh"),
            "--mode", "coverage",
            "--mruby-dir", src_root,
            "--output", tmp_bin
          )
        when "ruby"
          case shape
          when "ruby_afl"
            puts "Building Ruby-AFL coverage binary for #{label}..."
            fs = find_ruby_afl_fuzzer(topo_json, pair) || {}
            harness = fs["harness"].to_s
            with_ext = Array(fs["with_ext"]).map(&:to_s).reject(&:empty?)
            args = ["--mode", "cov"]
            args.push("--backend", mode) unless mode.empty?
            Array(fs["gem_dirs"]).each do |gd|
              next if gd.to_s.empty?

              args.push("--gem-dir", File.expand_path(gd.to_s, repo_root))
            end
            Array(fs["cflags"]).each do |cf|
              next if cf.to_s.empty?

              args.push("--cflag", cf.to_s)
            end
            Array(fs["instrument_ruby"]).each do |spec|
              next if spec.to_s.empty?

              args.push("--instrument-ruby", spec.to_s)
            end
            args.push(
              "--ruby-dir", src_root,
              "--harness", File.expand_path(harness, repo_root),
              "--with-ext", (with_ext.empty? ? "stringio" : with_ext.join(",")),
              "--output", tmp_bin
            )
            run_checked!(
              { "FUZZ_BUILD_DIR" => build_root },
              File.join(repo_root, "harnesses/ruby_afl/build_ruby_afl.sh"),
              *args
            )
          else
            puts "Building CRuby coverage binary for #{label}..."
            run_checked!(
              {},
              File.join(repo_root, "harnesses/cruby/build_cruby.sh"),
              "--mode", "coverage",
              "--ruby-dir", src_root,
              "--jit", "both",
              "--output", tmp_bin
            )
          end
        else
          build_prism_binary!(
            repo_root: repo_root,
            pair_work: pair_work,
            label: label,
            prism_root: File.expand_path(src_root, repo_root),
            prism_gen: gen_dir.empty? ? nil : File.expand_path(gen_dir, repo_root),
            cov_tmp_bin: File.expand_path(tmp_bin, repo_root),
            build_jobs: [build_jobs.to_i, 1].max,
            p_flags: p_flags
          )
        end
      end

      def self.build_prism_binary!(repo_root:, pair_work:, label:, prism_root:, prism_gen:, cov_tmp_bin:, build_jobs:, p_flags:)
        src_files = Dir.glob(File.join(prism_root, "src", "**", "*.c")).sort + [
          File.join(repo_root, "harnesses/prism/coverage.c"),
          File.join(repo_root, "harnesses/prism/parse.c")
        ]

        inc_flags = ["-I#{File.join(prism_root, 'include')}"]
        inc_flags << "-I#{prism_gen}" if prism_gen && Dir.exist?(prism_gen)
        inc_flags.push("-I#{File.join(repo_root, 'harnesses/prism')}", "-I#{File.join(repo_root, 'harnesses/prism/include')}")

        ccache_bin = ENV["FUZZ_CCACHE"].to_s.strip == "0" ? nil : find_exe("ccache")
        ccache_dir = nil
        if ccache_bin
          cands = []
          env_cdir = ENV["CCACHE_DIR"].to_s.strip
          cands << env_cdir unless env_cdir.empty?
          cands << "/ccache"
          cands << File.join(repo_root, ".cache", "ccache")
          cands << File.join(ENV.fetch("TMPDIR", "/tmp"), "ruby-fuzzer-ccache-#{Process.uid}")
          ccache_dir = cands.find do |d|
            begin
              FileUtils.mkdir_p(d) unless Dir.exist?(d)
              Dir.exist?(d) && File.writable?(d)
            rescue SystemCallError
              false
            end
          end
          ccache_bin = nil unless ccache_dir
        end

        img_id = ENV["FUZZ_IMAGE_ID"].to_s.strip
        ccache_base_env = if ccache_bin
                            ns = ["cc=clang", "cov=1"]
                            ns << "img=#{img_id[0, 19]}" unless img_id.empty?
                            {
                              "CCACHE_DIR" => ccache_dir,
                              "CCACHE_NOHASHDIR" => "1",
                              "CCACHE_SLOPPINESS" => "include_file_mtime,include_file_ctime,time_macros",
                              "CCACHE_NAMESPACE" => ns.join("|")
                            }
                          else
                            {}
                          end
        cc_prefix = ccache_bin ? [ccache_bin, "clang"] : ["clang"]

        ld_flags = []
        if find_exe("ld.lld")
          _o, st = Open3.capture2e("clang", "-fuse-ld=lld", "-x", "c", "-", "-o", File::NULL, stdin_data: "int main(void){return 0;}\n")
          ld_flags << "-fuse-ld=lld" if st.success?
        end
        gc_flags = RbConfig::CONFIG["host_os"].to_s.include?("darwin") ? ["-Wl,-dead_strip"] : ["-Wl,--gc-sections"]

        compile_parallel = lambda do |obj_dir, extra_cflags, extra_env: {}, chdir: pair_work|
          FileUtils.rm_rf(obj_dir)
          FileUtils.mkdir_p(obj_dir)
          objs = Array.new(src_files.size)
          q = Thread::Queue.new
          src_files.each_with_index { |src, idx| q.push([src, idx]) }
          err_mu = Mutex.new
          first_err = nil
          env = ccache_base_env.merge(extra_env)
          n_threads = [src_files.size, build_jobs].min

          Array.new(n_threads) do
            Thread.new do
              loop do
                break if err_mu.synchronize { !first_err.nil? }

                item = begin
                  q.pop(true)
                rescue ThreadError
                  break
                end
                src, idx = item
                obj = File.join(obj_dir, "#{idx}_#{File.basename(src, '.c')}.o")
                cmd = [*cc_prefix, *inc_flags, *extra_cflags, "-c", src, "-o", obj]
                out, st = Open3.capture2e(env, *cmd, chdir: chdir)
                if st.success?
                  objs[idx] = obj
                else
                  err_mu.synchronize { first_err ||= "Command failed (#{cmd.join(' ')}):\n#{out}" }
                  break
                end
              end
            end
          end.each(&:join)

          abort(first_err) if first_err
          objs
        end

        run_link = lambda do |*cmd|
          out, st = Open3.capture2e(*cmd, chdir: pair_work)
          abort("Link failed (#{cmd.join(' ')}):\n#{out}") unless st.success?
        end

        reach_obj_dir = File.join(pair_work, "obj_reach")
        cov_obj_dir = File.join(pair_work, "obj_cov")
        reach_bin = File.join(pair_work, "fuzz.reach")
        keeplist = File.join(pair_work, "keeplist")

        begin
          puts "Building reachability binary for #{label} (#{build_jobs} jobs#{ccache_bin ? ', ccache' : ''})..."
          reach_objs = compile_parallel.call(
            reach_obj_dir,
            ["-O0", "-DSLOW", "-flto", "-ffunction-sections", "-fdata-sections", *p_flags]
          )
          run_link.call("clang", "-O0", "-flto", *ld_flags, *gc_flags, *reach_objs, "-o", reach_bin)

          nm_out, nm_st = Open3.capture2("llvm-nm", "--defined-only", reach_bin)
          abort("llvm-nm failed on #{reach_bin}") unless nm_st.success?

          skip_re = /\A_?(?:main|run_file|run_stdin|setup_signal_handlers|handle_crash_signal|handle_stop_signal|harness|harness_parse|check_node_location|fuzz_.*|pm_fuzz_.*|pm_node_type|pm_diagnostic_type|pm_diagnostic_id_name)\z/
          syms = []
          nm_out.each_line do |line|
            cols = line.strip.split(/\s+/)
            next unless cols.size >= 3 && %w[T t].include?(cols[1])

            sym = cols[2]
            next if sym.match?(skip_re)

            syms << "fun:#{sym}"
          end
          File.write(keeplist, syms.uniq.sort.map { |s| "#{s}\n" }.join)
          fixed_t = Time.at(946_684_800)
          File.utime(fixed_t, fixed_t, keeplist)
        ensure
          FileUtils.rm_rf(reach_obj_dir)
          FileUtils.rm_f(reach_bin)
        end

        begin
          puts "Building coverage binary for #{label} (#{cov_tmp_bin})..."
          prof_instr_args = ccache_bin ? ["--ccache-skip", "-fprofile-instr-generate"] : ["-fprofile-instr-generate"]
          prof_list_args = ccache_bin ? ["--ccache-skip", "-fprofile-list=keeplist"] : ["-fprofile-list=keeplist"]
          cov_objs = compile_parallel.call(
            cov_obj_dir,
            [
              "-O1", "-DSLOW", "-DPROFILE", *p_flags,
              "-fcoverage-prefix-map=#{prism_root}=.",
              *prof_instr_args, "-fcoverage-mapping",
              *prof_list_args
            ],
            extra_env: ccache_bin ? { "CCACHE_EXTRAFILES" => "keeplist" } : {}
          )
          run_link.call("clang", "-O1", "-fprofile-instr-generate", "-fcoverage-mapping", *ld_flags, *cov_objs, "-o", cov_tmp_bin)
        ensure
          FileUtils.rm_rf(cov_obj_dir)
          FileUtils.rm_f(keeplist)
        end
      end

      def self.build_manifest(pair:, cov_bin:, build_root:, repo_root:, topo_json:, watch_paths:)
        skind = pair["source_kind"].to_s
        shape = pair["shape"].to_s
        mode = pair["mode"].to_s
        src_root = File.expand_path(pair["source_path"].to_s, repo_root)

        cov_src_root = src_root
        use_compilation_dir = (skind != "mruby" && skind != "ruby")
        filter_paths = []
        extra_coverage = nil

        ignore_regex = case skind
                       when "mruby" then MRUBY_IGNORE_REGEX
                       when "ruby"  then RUBY_IGNORE_REGEX
                       else              PRISM_IGNORE_REGEX
                       end

        replay = case skind
                 when "mruby"
                   {
                     "batch_size" => 64,
                     "crash_batch_size" => 1,
                     "batch_timeout" => "15s",
                     "single_timeout" => "0.2s",
                     "no_single_fallback" => false,
                     "max_jobs" => nil,
                     "isolated_workdir" => true,
                     "env" => {
                       "FUZZ_MRUBY_PRELUDE" => ENV.fetch("FUZZ_MRUBY_PRELUDE", "1"),
                       "FUZZ_MRUBY_MAX_OPS" => ENV.fetch("FUZZ_MRUBY_MAX_OPS", "5000"),
                       "FUZZ_MRUBY_MAX_ALLOC_MB" => ENV.fetch("FUZZ_MRUBY_MAX_ALLOC_MB", "1")
                     }
                   }
                 when "ruby"
                   if shape == "ruby_afl"
                     {
                       "batch_size" => 256,
                       "crash_batch_size" => 1,
                       "batch_timeout" => "30s",
                       "single_timeout" => "2s",
                       "no_single_fallback" => false,
                       "max_jobs" => nil,
                       "isolated_workdir" => true,
                       "env" => {
                         "FUZZ_PSYCH_RUBY_COV" => "0",
                         "FUZZ_JSON_RUBY_COV" => "0",
                         "FUZZ_DATE_RUBY_COV" => "0"
                       }
                     }
                   else
                     {
                       "batch_size" => 50,
                       "crash_batch_size" => 10,
                       "batch_timeout" => "25s",
                       "single_timeout" => "1s",
                       "no_single_fallback" => true,
                       "max_jobs" => 6,
                       "isolated_workdir" => true,
                       "env" => {
                         "RUBY_BOX" => ENV.fetch("RUBY_BOX", "1"),
                         "FUZZ_CRUBY_ENGINE" => ENV.fetch("FUZZ_CRUBY_ENGINE", "interp"),
                         "FUZZ_CRUBY_ALLOW_RACTOR" => ENV.fetch("FUZZ_CRUBY_ALLOW_RACTOR", "1"),
                         "FUZZ_CRUBY_MAX_OPS" => ENV.fetch("FUZZ_CRUBY_MAX_OPS", "15000"),
                         "FUZZ_CRUBY_TIMEOUT_MS" => ENV.fetch("FUZZ_CRUBY_TIMEOUT_MS", "100"),
                         "FUZZ_CRUBY_WALL_TIMEOUT_MS" => ENV.fetch("FUZZ_CRUBY_WALL_TIMEOUT_MS", "250"),
                         "FUZZ_CRUBY_MAX_ALLOC_MB" => ENV.fetch("FUZZ_CRUBY_MAX_ALLOC_MB", "512")
                       }
                     }
                   end
                 else
                   {
                     "batch_size" => 256,
                     "crash_batch_size" => 1,
                     "batch_timeout" => "15s",
                     "single_timeout" => "0.2s",
                     "no_single_fallback" => false,
                     "max_jobs" => nil,
                     "isolated_workdir" => false,
                     "env" => {}
                   }
                 end

        if skind == "ruby"
          case shape
          when "ruby_afl"
            rafl_cache_root = ENV.fetch("FUZZ_RUBY_AFL_CACHE_DIR", File.join(repo_root, "tmp", "ruby-afl-cache"))
            ruby_head, st = Open3.capture2("git", "-c", "safe.directory=*", "-C", src_root, "rev-parse", "HEAD")
            ruby_short = st.success? ? ruby_head.strip[0, 12] : ""
            legacy_src = File.join(build_root, "cruby-ruby-afl-src")
            cached_src = ruby_short.empty? ? "" : File.join(rafl_cache_root, "cruby-src-#{ruby_short}")
            if Dir.exist?(legacy_src)
              cov_src_root = legacy_src
            elsif !cached_src.empty? && Dir.exist?(cached_src)
              cov_src_root = cached_src
            end

            fs = find_ruby_afl_fuzzer(topo_json, pair) || {}
            gem_ext_dirs = Array(fs["gem_dirs"]).filter_map do |gd|
              next if gd.to_s.start_with?("oracles/")

              ext = File.expand_path(File.join(gd.to_s, "ext"), repo_root)
              ext if Dir.exist?(ext)
            end
            with_ext = Array(fs["with_ext"]).map(&:to_s).reject(&:empty?)
            if !gem_ext_dirs.empty?
              filter_paths.concat(gem_ext_dirs)
            else
              exts = with_ext.empty? ? [mode] : with_ext
              exts.each do |e|
                filter_paths << "ext/#{e}" if !e.empty? && Dir.exist?(File.join(cov_src_root, "ext", e))
              end
            end

            if %w[libyaml libfyaml].include?(mode)
              slug = (with_ext.empty? ? "psych" : with_ext.join(",")).tr(",/", "__")
              yaml_src = File.join(build_root, "ruby-afl-build-cov-#{slug}-#{mode}-cov", "yaml-build")
              if Dir.exist?(yaml_src)
                filter_paths << yaml_src
              elsif !ruby_short.empty?
                Dir.glob(File.join(rafl_cache_root, "build-#{ruby_short}-cov-*-#{mode}-cov", "yaml-build")).each do |ydir|
                  filter_paths << ydir if Dir.exist?(ydir)
                end
              end
            end

            rafl_cov_args = []
            unless fs.empty?
              rafl_cov_args.push("--harness", File.expand_path(fs["harness"].to_s, repo_root))
              Array(fs["instrument_ruby"]).each { |spec| rafl_cov_args.push("--instrument-ruby", spec.to_s) }
              Array(fs["gem_dirs"]).each do |gd|
                lib = File.expand_path(File.join(gd.to_s, "lib"), repo_root)
                rafl_cov_args.push("--extra-load-path", lib) if Dir.exist?(lib)
              end
            end
            unless rafl_cov_args.empty?
              extra_coverage = {
                "required_report_file" => "ruby_coverage.json",
                "primary_copy_files" => %w[ruby_coverage.txt ruby_coverage.json ruby_coverage.html ruby_coverage.lcov],
                "env" => { "LLVM_PROFILE_FILE" => File::NULL },
                "cmd_template" => [
                  "{binary}", "--ruby-script", File.join(repo_root, "report", "ruby_coverage.rb"),
                  "--ruby-dir", "{src_root}",
                  *rafl_cov_args,
                  "--list", "{queue_list}",
                  "--list", "{crash_list}",
                  "--out-dir", "{report_dir}",
                  "--append-lcov", "{lcov_path}",
                  "--append-summary", "{summary_path}"
                ]
              }
            end
          else
            cand = File.join(build_root, "cruby-src")
            cov_src_root = cand if Dir.exist?(cand)
          end
        end

        cov_objects = []
        obj_list_path = "#{cov_bin}.objects.json"
        if File.file?(obj_list_path)
          begin
            parsed_objs = JSON.parse(File.read(obj_list_path, encoding: "UTF-8"))
            cov_objects = parsed_objs.map(&:to_s).select { |p| File.file?(p) } if parsed_objs.is_a?(Array)
          rescue SystemCallError, IOError, JSON::ParserError
            cov_objects = []
          end
        end

        Manifest.new(
          "schema_version" => Manifest::SCHEMA_VERSION,
          "pair_id" => pair["id"].to_s,
          "binary" => cov_bin,
          "coverage_objects" => cov_objects,
          "coverage_src_root" => cov_src_root,
          "use_compilation_dir" => use_compilation_dir,
          "coverage_filter_paths" => filter_paths,
          "coverage_ignore_regex" => ignore_regex,
          "watch_paths" => watch_paths,
          "replay" => replay,
          "extra_coverage" => extra_coverage
        )
      end
    end
  end
end
