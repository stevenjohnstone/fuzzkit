#!/usr/bin/env ruby
# frozen_string_literal: true

# Exports a flat, content-addressed, deduplicated seed snapshot from a campaign
# workspace's AFL++ worker queues as:
#   - a pure-Ruby OCI 1.1 Image Layout (`--oci DIR`, artifactType
#     `application/vnd.fuzzkit.corpus.v1+json`, zero container runtime needed)
#   - and/or an unpacked flat directory (`--out DIR`: `corpus/` + `manifest.json`).
#
# Usage:
#   ./bin/snapshot_corpus.rb WORKSPACE --oci DIR [--tag REF] [options]
#   ./bin/snapshot_corpus.rb WORKSPACE --out DIR [options]

require "digest"
require "fileutils"
require "json"
require "optparse"
require "rubygems/package"
require "stringio"
require "time"
require "zlib"

module FuzzSnapshotCorpus
  OCI_LAYOUT_VERSION = "1.0.0"
  OCI_INDEX_MEDIA_TYPE = "application/vnd.oci.image.index.v1+json"
  OCI_MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"
  OCI_EMPTY_MEDIA_TYPE = "application/vnd.oci.empty.v1+json"
  ARTIFACT_TYPE = "application/vnd.fuzzkit.corpus.v1+json"
  MANIFEST_BLOB_MEDIA_TYPE = "application/vnd.fuzzkit.corpus.manifest.v1+json"
  CORPUS_LAYER_MEDIA_TYPE = "application/vnd.fuzzkit.corpus.tar+gzip"

  SHAPE_DEFAULT_HEADER_BYTES = {
    "custom" => 0,
    "ruby_afl" => 2
  }.freeze

  module_function

  def load_topology(workspace)
    candidates = [
      File.join(workspace, "build", "topology.resolved.json"),
      File.join(workspace, "snapshot", "topology.resolved.json"),
      File.join(workspace, "bin", "topology.json")
    ]
    path = candidates.find { |p| File.exist?(p) }
    path ? JSON.parse(File.read(path)) : nil
  end

  def load_versions(workspace)
    path = File.join(workspace, "bin", "versions.json")
    return nil unless File.exist?(path)

    JSON.parse(File.read(path))
  rescue StandardError
    nil
  end

  def worker_map(topo)
    return {} unless topo

    workers = topo["workers"]
    if workers.is_a?(Hash)
      workers
    elsif workers.is_a?(Array)
      workers.each_with_object({}) do |w, h|
        next unless w.is_a?(Hash)

        id = (w["id"] || w["name"]).to_s
        h[id] = w unless id.empty?
      end
    else
      {}
    end
  end

  def discover_worker_queues(workspace, topo: nil, sync_group: nil)
    queues = []
    wmap = worker_map(topo)
    if !wmap.empty?
      wmap.each do |wname, wspec|
        sg = (wspec["sync_group"] || "afl").to_s
        next if sync_group && sg != sync_group

        qdir = File.join(workspace, sg, wname.to_s, "queue")
        queues << { sync_group: sg, worker: wname.to_s, queue_dir: qdir } if Dir.exist?(qdir)
      end
    else
      Dir.glob(File.join(workspace, "*", "*", "queue")).sort.each do |qdir|
        parts = qdir.sub(%r{\A#{Regexp.escape(workspace)}/}, "").split("/")
        next unless parts.length == 3

        sg, wname = parts[0], parts[1]
        next if sync_group && sg != sync_group

        queues << { sync_group: sg, worker: wname, queue_dir: qdir }
      end
    end
    queues
  end

  def header_bytes_for(topo, worker_name)
    return 0 unless topo && topo["fuzzers"].is_a?(Hash)

    wspec = worker_map(topo)[worker_name.to_s]
    return 0 unless wspec

    fspec = topo["fuzzers"][wspec["fuzzer"].to_s]
    return 0 unless fspec

    return Integer(fspec["header_bytes"]) unless fspec["header_bytes"].nil?

    env_hdr = wspec.dig("env", "PRISM_MUTATOR_HEADER_BYTES")
    return Integer(env_hdr) if env_hdr && !env_hdr.to_s.strip.empty?

    shape = fspec["shape"].to_s
    SHAPE_DEFAULT_HEADER_BYTES.fetch(shape, 4)
  rescue StandardError
    0
  end

  def collect_unique_seeds(queues, max_bytes: nil, strip_header: :auto, topo: nil)
    by_hash = {}
    total_files = 0
    skipped_size = 0
    stripped_count = 0

    queues.each do |q|
      hdr = case strip_header
            when :auto then header_bytes_for(topo, q[:worker])
            when Integer then strip_header
            else 0
            end

      Dir.each_child(q[:queue_dir]) do |name|
        next if name.start_with?(".")

        path = File.join(q[:queue_dir], name)
        next unless File.file?(path)

        total_files += 1
        data = File.binread(path)
        if hdr > 0
          next if data.bytesize <= hdr

          data = data.byteslice(hdr..)
          stripped_count += 1
        end

        size = data.bytesize
        if max_bytes && size > max_bytes
          skipped_size += 1
          next
        end

        sha = Digest::SHA256.hexdigest(data)
        next if by_hash.key?(sha)

        by_hash[sha] = { sha256: sha, size: size, data: data }
      end
    end

    {
      seeds: by_hash,
      total_files: total_files,
      skipped_size: skipped_size,
      stripped_count: stripped_count
    }
  end

  def collect_from_sqlite(db_path, max_bytes: nil, strip_header: :auto, topo: nil, sync_group: nil)
    require "tmpdir"
    wmap = worker_map(topo)
    allowed_workers = if sync_group && !wmap.empty?
                        wmap.select { |_, ws| (ws["sync_group"] || "afl").to_s == sync_group }.keys
                      else
                        []
                      end

    by_hash = {}
    total_files = 0
    skipped_size = 0
    stripped_count = 0
    workers_seen = {}

    Dir.mktmpdir("fuzzkit-sqlite-snap") do |tmp|
      py = <<~PY
        import json, os, sqlite3, sys
        db_path, out_dir = sys.argv[1], sys.argv[2]
        allowed = [w for w in sys.argv[3:] if w]
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        if allowed:
            ph = ",".join("?" * len(allowed))
            rows = conn.execute(f"""
                SELECT MIN(e.worker), b.sha256, b.data
                FROM blobs b
                JOIN entries e ON e.sha256 = b.sha256
                WHERE e.quarantined = 0 AND e.worker IN ({ph})
                GROUP BY b.sha256
                ORDER BY b.rowid ASC
            """, allowed).fetchall()
        else:
            rows = conn.execute("""
                SELECT MIN(e.worker), b.sha256, b.data
                FROM blobs b
                JOIN entries e ON e.sha256 = b.sha256
                WHERE e.quarantined = 0
                GROUP BY b.sha256
                ORDER BY b.rowid ASC
            """).fetchall()
        meta = []
        for idx, (worker, sha, data) in enumerate(rows):
            fname = f"{idx:06d}"
            with open(os.path.join(out_dir, fname), "wb") as f:
                f.write(data)
            meta.append({"file": fname, "worker": worker})
        with open(os.path.join(out_dir, "_index.json"), "w") as f:
            json.dump(meta, f)
        conn.close()
      PY
      raise "Failed to read SQLite corpus #{db_path}" unless system("python3", "-c", py, db_path, tmp, *allowed_workers)

      entries = JSON.parse(File.read(File.join(tmp, "_index.json")))
      entries.each do |ent|
        worker = ent["worker"].to_s
        workers_seen[worker] = true
        hdr = case strip_header
              when :auto then header_bytes_for(topo, worker)
              when Integer then strip_header
              else 0
              end
        total_files += 1
        data = File.binread(File.join(tmp, ent["file"]))
        if hdr > 0
          next if data.bytesize <= hdr

          data = data.byteslice(hdr..)
          stripped_count += 1
        end
        size = data.bytesize
        if max_bytes && size > max_bytes
          skipped_size += 1
          next
        end
        sha = Digest::SHA256.hexdigest(data)
        next if by_hash.key?(sha)

        by_hash[sha] = { sha256: sha, size: size, data: data }
      end
    end

    {
      seeds: by_hash,
      total_files: total_files,
      skipped_size: skipped_size,
      stripped_count: stripped_count,
      worker_count: workers_seen.size,
      sync_groups: sync_group ? [sync_group] : ["libafl"]
    }
  end

  def assign_seed_names(seeds)
    used = {}
    seeds.keys.sort.map do |sha|
      name = sha[0, 16]
      name = sha if used.key?(name)
      used[name] = true
      [name, seeds[sha][:data]]
    end
  end

  def build_corpus_targz(named_seeds)
    buf = StringIO.new
    buf.set_encoding(Encoding::BINARY)
    gz = Zlib::GzipWriter.new(buf, Zlib::DEFAULT_COMPRESSION)
    gz.mtime = 0
    Gem::Package::TarWriter.new(gz) do |tar|
      named_seeds.each do |name, data|
        tar.add_file_simple("corpus/#{name}", 0o644, data.bytesize) do |io|
          io.write(data)
        end
      end
    end
    gz.close
    buf.string
  end

  def write_blob(blobs_dir, bytes)
    sha = Digest::SHA256.hexdigest(bytes)
    File.binwrite(File.join(blobs_dir, sha), bytes)
    { digest: "sha256:#{sha}", size: bytes.bytesize }
  end

  def write_oci_layout(oci_dir:, manifest:, named_seeds:, tag: nil)
    blobs_dir = File.join(oci_dir, "blobs", "sha256")
    FileUtils.rm_rf(oci_dir)
    FileUtils.mkdir_p(blobs_dir)

    empty_desc = write_blob(blobs_dir, "{}")
    meta_bytes = "#{JSON.pretty_generate(manifest)}\n"
    meta_desc = write_blob(blobs_dir, meta_bytes)
    corpus_targz = build_corpus_targz(named_seeds)
    corpus_desc = write_blob(blobs_dir, corpus_targz)

    annotations = {
      "org.opencontainers.image.created" => manifest["created_at"],
      "org.opencontainers.image.title" => manifest["campaign"],
      "org.fuzzkit.corpus.run_id" => manifest["run_id"],
      "org.fuzzkit.corpus.seed_count" => manifest["seed_count"].to_s,
      "org.fuzzkit.corpus.total_bytes" => manifest["total_bytes"].to_s
    }.compact

    oci_manifest = {
      "schemaVersion" => 2,
      "mediaType" => OCI_MANIFEST_MEDIA_TYPE,
      "artifactType" => ARTIFACT_TYPE,
      "config" => {
        "mediaType" => OCI_EMPTY_MEDIA_TYPE,
        "digest" => empty_desc[:digest],
        "size" => empty_desc[:size]
      },
      "layers" => [
        {
          "mediaType" => MANIFEST_BLOB_MEDIA_TYPE,
          "digest" => meta_desc[:digest],
          "size" => meta_desc[:size],
          "annotations" => { "org.opencontainers.image.title" => "manifest.json" }
        },
        {
          "mediaType" => CORPUS_LAYER_MEDIA_TYPE,
          "digest" => corpus_desc[:digest],
          "size" => corpus_desc[:size],
          "annotations" => { "org.opencontainers.image.title" => "corpus.tar.gz" }
        }
      ],
      "annotations" => annotations
    }
    manifest_desc = write_blob(blobs_dir, "#{JSON.generate(oci_manifest)}\n")

    index_entry = {
      "mediaType" => OCI_MANIFEST_MEDIA_TYPE,
      "artifactType" => ARTIFACT_TYPE,
      "digest" => manifest_desc[:digest],
      "size" => manifest_desc[:size]
    }
    ref_name = tag && !tag.empty? ? tag : (manifest["run_id"] || manifest["campaign"] || "latest")
    index_entry["annotations"] = { "org.opencontainers.image.ref.name" => ref_name.to_s }

    oci_index = {
      "schemaVersion" => 2,
      "mediaType" => OCI_INDEX_MEDIA_TYPE,
      "manifests" => [index_entry]
    }

    File.write(File.join(oci_dir, "oci-layout"), "#{JSON.generate({ 'imageLayoutVersion' => OCI_LAYOUT_VERSION })}\n")
    File.write(File.join(oci_dir, "index.json"), "#{JSON.pretty_generate(oci_index)}\n")

    {
      oci_dir: oci_dir,
      ref: ref_name.to_s,
      manifest_digest: manifest_desc[:digest],
      corpus_digest: corpus_desc[:digest],
      corpus_targz_bytes: corpus_desc[:size]
    }
  end

  def export_snapshot(workspace:, out_dir: nil, oci_dir: nil, tag: nil, sync_group: nil, max_bytes: nil, strip_header: :auto, run_id: nil, campaign: nil, dry_run: false)
    topo = load_topology(workspace)
    versions = load_versions(workspace)
    queues = discover_worker_queues(workspace, topo: topo, sync_group: sync_group)
    corpus_db = File.join(workspace, "corpus.db")
    if queues.empty? && File.file?(corpus_db)
      collected = collect_from_sqlite(corpus_db, max_bytes: max_bytes, strip_header: strip_header, topo: topo, sync_group: sync_group)
      worker_count = collected[:worker_count]
      sync_groups = collected[:sync_groups]
    else
      raise "No worker queues found under #{workspace}" if queues.empty?

      collected = collect_unique_seeds(queues, max_bytes: max_bytes, strip_header: strip_header, topo: topo)
      worker_count = queues.size
      sync_groups = queues.map { |q| q[:sync_group] }.uniq.sort
    end
    seeds = collected[:seeds]
    total_bytes = seeds.values.sum { |s| s[:size] }

    manifest = {
      "schema_version" => 1,
      "created_at" => Time.now.utc.iso8601,
      "campaign" => campaign || topo&.dig("name") || topo&.dig("campaign"),
      "run_id" => run_id,
      "sync_groups" => sync_groups,
      "worker_count" => worker_count,
      "source_queue_files" => collected[:total_files],
      "headers_stripped" => collected[:stripped_count],
      "skipped_over_max_bytes" => collected[:skipped_size],
      "max_bytes" => max_bytes,
      "seed_count" => seeds.size,
      "total_bytes" => total_bytes,
      "versions" => versions
    }.compact

    oci_result = nil
    unless dry_run
      named_seeds = assign_seed_names(seeds)

      if out_dir && !out_dir.empty?
        corpus_dir = File.join(out_dir, "corpus")
        FileUtils.rm_rf(corpus_dir)
        FileUtils.mkdir_p(corpus_dir)
        named_seeds.each do |name, data|
          File.binwrite(File.join(corpus_dir, name), data)
        end
        File.write(File.join(out_dir, "manifest.json"), "#{JSON.pretty_generate(manifest)}\n")
      end

      if oci_dir && !oci_dir.empty?
        oci_result = write_oci_layout(oci_dir: oci_dir, manifest: manifest, named_seeds: named_seeds, tag: tag)
      end
    end

    { manifest: manifest, oci: oci_result }
  end

  def main(argv)
    opts = {
      out_dir: nil,
      oci_dir: nil,
      tag: nil,
      sync_group: nil,
      max_bytes: nil,
      strip_header: :auto,
      run_id: nil,
      campaign: nil,
      dry_run: false
    }

    parser = OptionParser.new do |o|
      o.banner = "Usage: snapshot_corpus.rb WORKSPACE [options]"
      o.on("--oci DIR", "Write pure-Ruby OCI 1.1 Image Layout to DIR") { |v| opts[:oci_dir] = v }
      o.on("--tag REF", "OCI ref.name tag in index.json (default: run_id)") { |v| opts[:tag] = v }
      o.on("--out DIR", "Export unpacked flat directory (DIR/corpus/ + DIR/manifest.json)") { |v| opts[:out_dir] = v }
      o.on("--sync-group ID", "Snapshot only the named sync group") { |v| opts[:sync_group] = v }
      o.on("--max-bytes N", Integer, "Exclude seeds larger than N bytes") { |v| opts[:max_bytes] = v }
      o.on("--strip-header N", Integer, "Strip N leading header bytes (default: auto from topology)") { |v| opts[:strip_header] = v }
      o.on("--keep-header", "Do not strip harness header bytes") { opts[:strip_header] = 0 }
      o.on("--run-id ID", "Run ID metadata for manifest.json") { |v| opts[:run_id] = v }
      o.on("--campaign NAME", "Campaign name metadata for manifest.json") { |v| opts[:campaign] = v }
      o.on("--dry-run", "Print seed counts without writing files") { opts[:dry_run] = true }
    end
    parser.parse!(argv)

    workspace = argv.shift
    raise "WORKSPACE argument required" unless workspace && !workspace.empty?
    if !opts[:dry_run] && opts[:oci_dir].to_s.empty? && opts[:out_dir].to_s.empty?
      raise "--oci DIR or --out DIR is required unless --dry-run"
    end

    res = export_snapshot(
      workspace: workspace,
      out_dir: opts[:out_dir],
      oci_dir: opts[:oci_dir],
      tag: opts[:tag],
      sync_group: opts[:sync_group],
      max_bytes: opts[:max_bytes],
      strip_header: opts[:strip_header],
      run_id: opts[:run_id],
      campaign: opts[:campaign],
      dry_run: opts[:dry_run]
    )
    manifest = res[:manifest]
    oci = res[:oci]

    puts "Snapshot #{opts[:dry_run] ? '(dry-run) ' : ''}complete:"
    puts "  sync_groups : #{manifest['sync_groups'].join(', ')} (#{manifest['worker_count']} workers)"
    puts "  queue files : #{manifest['source_queue_files']} -> #{manifest['seed_count']} unique seeds (#{manifest['total_bytes']} bytes, stripped=#{manifest['headers_stripped']})"
    puts "  skipped     : #{manifest['skipped_over_max_bytes']} (> #{manifest['max_bytes']}B)" if manifest["max_bytes"]
    if oci
      puts "  oci layout  : #{oci[:oci_dir]} (ref=#{oci[:ref]}, corpus.tar.gz=#{oci[:corpus_targz_bytes]}B, manifest=#{oci[:manifest_digest]})"
    end
    puts "  flat dir    : #{opts[:out_dir]}" if opts[:out_dir] && !opts[:dry_run]
    0
  rescue StandardError => e
    warn "snapshot-corpus error: #{e.message}"
    1
  end
end

exit(FuzzSnapshotCorpus.main(ARGV)) if $PROGRAM_NAME == __FILE__
