# frozen_string_literal: true

require "socket"
require "rbconfig"

module RubyFuzzer
  module Campaign
    # First-class host-side TCP proxy for `bin/monitor.rb` running inside a
    # hermetic container (especially Apple `container` VMs where a running
    # volume cannot be double-mounted and `exec` cannot publish new ports).
    module MonitorProxy
      module_function

      # Returns a lightweight Handle (`#port`, `#stop`, `#join`) running a
      # multi-threaded TCPServer forwarding `bind_host:bind_port` -> `target_host:target_port`.
      class Handle
        attr_reader :bind_host, :port, :target_host, :target_port

        def initialize(server, thread, bind_host:, target_host:, target_port:)
          @server = server
          @thread = thread
          @bind_host = bind_host
          @port = server.addr[1]
          @target_host = target_host
          @target_port = target_port
          @stopped = false
        end

        def stop
          return if @stopped

          @stopped = true
          begin
            @server.close
          rescue IOError
            nil
          end
          @thread.join(2)
        end

        def join
          @thread.join
        end
      end

      def start_tcp_proxy(bind_host: "127.0.0.1", bind_port: 8080, target_host:, target_port:)
        server = TCPServer.new(bind_host, bind_port)
        thread = Thread.new do
          loop do
            begin
              client = server.accept
            rescue IOError, Errno::EBADF, Errno::EINVAL
              break
            end

            Thread.new(client) do |cli|
              up = nil
              begin
                up = TCPSocket.new(target_host, target_port)
                t1 = Thread.new do
                  begin
                    IO.copy_stream(cli, up)
                  rescue StandardError
                    nil
                  ensure
                    begin
                      up.close_write
                    rescue StandardError
                      nil
                    end
                  end
                end
                t2 = Thread.new do
                  begin
                    IO.copy_stream(up, cli)
                  rescue StandardError
                    nil
                  ensure
                    begin
                      cli.close_write
                    rescue StandardError
                      nil
                    end
                  end
                end
                t1.join
                t2.join
              rescue StandardError
                nil
              ensure
                begin
                  cli.close
                rescue StandardError
                  nil
                end
                begin
                  up&.close
                rescue StandardError
                  nil
                end
              end
            end
          end
        end

        Handle.new(server, thread, bind_host: bind_host, target_host: target_host, target_port: target_port)
      end

      def port_open?(host, port, timeout: 0.5)
        sock = Socket.tcp(host, port, connect_timeout: timeout)
        sock.close
        true
      rescue StandardError
        false
      end

      def wait_for_port(host, port, timeout: 8.0)
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
        loop do
          return true if port_open?(host, port, timeout: 0.5)
          return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

          sleep 0.2
        end
      end

      # Serves `bin/monitor.rb` for a campaign workspace or running hermetic container.
      def run!(ctx, port: 8080, host: "127.0.0.1", extra_args: [], dry_run: false)
        ws = ctx[:ws]
        fuzz_root = ctx[:fuzz_root]
        once = extra_args.include?("--once")

        if ctx[:hermetic] && !Campaign.in_docker?
          guest_ws = Campaign.guest_path_for(ws[:fuzz_dir], ctx, ws_key: "dir")
          cname = ctx[:container_name]
          mon_cmd = ["ruby", "./bin/monitor.rb", guest_ws, "--host", "0.0.0.0", "--port", port.to_s, *extra_args]

          if !once && Campaign.container_running?(cname)
            return run_live_proxy!(cname: cname, mon_cmd: mon_cmd, host: host, port: port, dry_run: dry_run)
          end

          ports = once ? [] : ["#{host}:#{port}:#{port}"]
          Campaign.run_in_container!(ctx, mon_cmd, interactive: true, include_caches: false, ports: ports, dry_run: dry_run)
          return 0
        end

        mon_cmd = [RbConfig.ruby, File.join(fuzz_root, "bin", "monitor.rb"), ws[:fuzz_dir], "--host", host, "--port", port.to_s, *extra_args]
        if dry_run
          puts mon_cmd.join(" ")
          return 0
        end
        system(*mon_cmd, chdir: fuzz_root) ? 0 : 1
      end

      def run_live_proxy!(cname:, mon_cmd:, host:, port:, dry_run: false)
        target_ip = ContainerRuntime.container_ip(cname)
        if dry_run
          puts "[dry-run] exec #{cname}: #{mon_cmd.join(' ')}"
          puts "[dry-run] proxy http://#{host}:#{port} -> #{target_ip || '<container-ip>'}:#{port}"
          return 0
        end

        raise CampaignError, "Could not determine IP address for running container '#{cname}'" unless target_ip

        exec_pid = nil
        unless port_open?(target_ip, port, timeout: 0.5)
          exec_cmd = ContainerRuntime.exec_cmd(cname, mon_cmd, interactive: false, tty: false, workdir: "/ruby-fuzzer")
          exec_pid = Process.spawn(*exec_cmd, out: File::NULL, err: File::NULL)
          unless wait_for_port(target_ip, port, timeout: 8.0)
            begin
              Process.kill("TERM", exec_pid)
            rescue Errno::ESRCH
              nil
            end
            raise CampaignError, "Timed out waiting for bin/monitor.rb on #{target_ip}:#{port} inside '#{cname}'"
          end
        end

        handle = start_tcp_proxy(bind_host: host, bind_port: port, target_host: target_ip, target_port: port)
        puts "Monitor proxy listening on http://#{host}:#{handle.port} -> #{target_ip}:#{port} (container: #{cname})"
        puts "Press Ctrl-C to stop."

        prev_int = trap("INT") { handle.stop }
        prev_term = trap("TERM") { handle.stop }
        begin
          handle.join
        ensure
          trap("INT", prev_int)
          trap("TERM", prev_term)
          handle.stop
          if exec_pid
            begin
              Process.kill("TERM", exec_pid)
              Process.waitpid(exec_pid)
            rescue StandardError
              nil
            end
          end
        end
        0
      end
    end
  end
end
