# frozen_string_literal: true

require "minitest/autorun"
require "net/http"
require "socket"
require_relative "../runtime/campaign"

class MonitorProxyTest < Minitest::Test
  def test_parse_apple_containers_extracts_ipv4_address
    json = <<~JSON
      [
        {
          "id": "ruby-fuzzer-run-xml-hybrid-libafl",
          "configuration": {
            "labels": {
              "ruby_fuzzer.campaign": "xml_hybrid",
              "ruby_fuzzer.run_id": "xml-hybrid-libafl"
            }
          },
          "status": {
            "state": "running",
            "startedDate": "2026-12-27T12:04:15Z",
            "networks": [
              {
                "ipv4Address": "192.168.64.90/24",
                "network": "default"
              }
            ]
          }
        }
      ]
    JSON

    entries = RubyFuzzer::Campaign::ContainerRuntime.parse_apple_containers(json)
    assert_equal 1, entries.size
    assert_equal "ruby-fuzzer-run-xml-hybrid-libafl", entries[0]["name"]
    assert_equal "192.168.64.90", entries[0]["ip"]
  end

  def test_tcp_proxy_forwards_http_and_shuts_down_cleanly
    upstream = TCPServer.new("127.0.0.1", 0)
    up_port = upstream.addr[1]
    up_thread = Thread.new do
      cli = upstream.accept
      cli.gets
      cli.write("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
      cli.close
    rescue IOError
      nil
    end

    handle = RubyFuzzer::Campaign::MonitorProxy.start_tcp_proxy(
      bind_host: "127.0.0.1",
      bind_port: 0,
      target_host: "127.0.0.1",
      target_port: up_port
    )

    resp = Net::HTTP.get_response(URI("http://127.0.0.1:#{handle.port}/"))
    assert_equal "200", resp.code
    assert_equal "hello", resp.body
  ensure
    handle&.stop
    upstream&.close
    up_thread&.join(1)
  end
end
