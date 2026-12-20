# frozen_string_literal: true

require "digest"
require "fileutils"

module FuzzKit
  # Resolves local paths or remote git forge URLs (GitHub/GitLab/etc.) at a
  # specific branch, tag, or SHA, adds `lib/` to `$LOAD_PATH`, and registers
  # the source with the load-time Prism instrumenter.
  module Source
    Spec = Struct.new(:name, :url, :ref, :path, :lib_dir, :ext_dirs, keyword_init: true)

    module_function

    def remote_url?(str)
      str.start_with?("http://", "https://", "git@", "ssh://", "git://")
    end

    def resolve(url_or_path, ref: nil, tag: nil, sha: nil, workdir: ".fuzzkit", instrumenter: nil)
      target = url_or_path.to_s
      git_ref = sha || tag || ref

      local_path = if remote_url?(target)
                     checkout_remote(target, git_ref, workdir: workdir)
                   else
                     abs = File.expand_path(target)
                     raise ArgumentError, "FuzzKit.source: path not found: #{abs}" unless File.exist?(abs)

                     abs
                   end

      lib_dir = Dir.exist?(File.join(local_path, "lib")) ? File.join(local_path, "lib") : local_path
      $LOAD_PATH.unshift(lib_dir) unless $LOAD_PATH.include?(lib_dir)
      instrumenter&.add_path(lib_dir)

      ext_dirs = Dir.glob(File.join(local_path, "ext", "**", "extconf.rb")).map { |f| File.dirname(f) }.sort
      name = File.basename(local_path).sub(/\.git\z/, "")

      Spec.new(
        name: name,
        url: remote_url?(target) ? target : nil,
        ref: git_ref,
        path: local_path,
        lib_dir: lib_dir,
        ext_dirs: ext_dirs
      )
    end

    def checkout_remote(url, git_ref, workdir:)
      slug = url.sub(%r{\.git\z}, "").split("/").last.to_s.gsub(/[^a-zA-Z0-9_-]/, "_")
      ref_tag = git_ref ? git_ref.to_s.gsub(/[^a-zA-Z0-9._-]/, "_")[0, 24] : "HEAD"
      key = Digest::SHA256.hexdigest("#{url}@#{git_ref}")[0, 8]
      dst = File.expand_path(File.join(workdir, "sources", "#{slug}-#{ref_tag}-#{key}"))
      return dst if Dir.exist?(File.join(dst, ".git"))

      FileUtils.mkdir_p(File.dirname(dst))
      ok = system("git", "clone", "--depth", "1", url, dst)
      raise "FuzzKit.source: failed to clone #{url}" unless ok

      if git_ref && !git_ref.to_s.empty?
        system("git", "-C", dst, "fetch", "--depth", "1", "origin", git_ref.to_s)
        unless system("git", "-C", dst, "checkout", "--quiet", git_ref.to_s)
          raise "FuzzKit.source: failed to checkout ref '#{git_ref}' in #{url}"
        end
      end
      dst
    end
  end
end
