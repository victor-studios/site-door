# frozen_string_literal: true

# Tests for the Ruby port: the shared vectors (../../vectors.json) and the port's own behaviour. Ruby's own gems only: ruby test/site_door_test.rb
require "minitest/autorun"
require "json"
require "socket"
require "tmpdir"
require "fileutils"
require_relative "../lib/site_door"

V = JSON.parse(File.read(File.join(__dir__, "..", "..", "..", "vectors.json"), encoding: "UTF-8"))
SITE, SECRET, KEY, NOW = V.values_at("site", "secret", "key", "now")

# The six tools every port's test serves (SPEC.md section 9).
TOOLS = {
  echo: { description: "Gives back what it was given.", input: { "type" => "object", "properties" => { "text" => { "type" => "string" } } },
          run: ->(args, ctx) { { "echo" => args, "for" => ctx[:user] ? ctx[:user]["id"] : "team" } } },
  whoami: { description: "Says who the call is for.", who: "user", run: ->(_args, ctx) { { "user" => ctx[:user] } } },
  stats: { description: "Numbers for the business.", who: "team", run: ->(_args, _ctx) { { "orders" => 3 } } },
  refuse: { description: "Always refuses.", run: ->(_args, _ctx) { raise SiteDoor::Refusal, "No order by that number." } },
  boom: { description: "Always breaks.", run: ->(_args, _ctx) { raise "database password is hunter2" } },
  nothing: { description: "Answers nothing.", run: ->(_args, _ctx) {} },
}.freeze

# A receiver on this machine: checks each push the way SPEC.md says.
class Receiver
  attr_reader :pushes, :url
  attr_accessor :answer

  def initialize(secret = SECRET)
    @pushes = []
    @answer = 0
    @server = TCPServer.new("127.0.0.1", 0)
    @url = "http://127.0.0.1:#{@server.addr[1]}/hooks/site-door"
    @thread = Thread.new do
      loop do
        client = @server.accept
        headers = {}
        client.gets
        while (line = client.gets) && line != "\r\n"
          k, v = line.chomp.split(": ", 2)
          headers[k.downcase] = v
        end
        raw = client.read(headers["content-length"].to_i)
        ok = SiteDoor.verify_body(secret, headers["x-site-door-timestamp"], raw, headers["x-site-door-signature"])
        @pushes << { ok: ok, headers: headers, raw: raw.dup.force_encoding("UTF-8"), events: ok ? JSON.parse(raw)["events"] : [] }
        status = @answer.zero? ? (ok ? 200 : 401) : @answer
        client.write("HTTP/1.1 #{status} X\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
        client.close
      end
    rescue IOError, Errno::EBADF
      nil
    end
  end

  def close
    @server.close
    @thread.kill
  end
end

class VectorsTest < Minitest::Test
  def test_push_signatures
    assert_operator V["body_signatures"].length, :>=, 4
    V["body_signatures"].each do |v|
      assert_equal v["signature"], SiteDoor.sign_body(v["secret"], v["timestamp"], v["body"]), v["name"]
      assert_equal v["signature"], SiteDoor.sign_body(v["secret"], v["timestamp"], v["body"].b), v["name"]
      assert SiteDoor.verify_body(v["secret"], v["timestamp"].to_s, v["body"], v["signature"], now: v["timestamp"]), v["name"]
      refute SiteDoor.verify_body(v["secret"], v["timestamp"].to_s, "#{v["body"]} ", v["signature"], now: v["timestamp"]), v["name"]
    end
  end

  def test_signed_users
    assert_operator V["user_signatures"].length, :>=, 5
    V["user_signatures"].each do |v|
      u = v["user"]
      assert_equal v["canonical"], SiteDoor.user_canonical(v["site"], u["id"], u["email"], u["name"], v["tool"], v["at"]), v["name"]
      assert_equal v["signature"], SiteDoor.user_signature(v["secret"], v["site"], u["id"], u["email"], u["name"], v["tool"], v["at"]), v["name"]
      assert_equal v["meta"], SiteDoor.sign_user(v["secret"], v["site"], u["id"], v["tool"], email: u["email"], name: u["name"], at: v["at"]), v["name"]
    end
  end

  def test_identity_tokens_are_the_same_bytes
    assert_operator V["identity_tokens"].length, :>=, 6
    V["identity_tokens"].each do |v|
      door = SiteDoor::Door.new(site: v["site"], secret: v["secret"], url: false, now: -> { v["now"] })
      u = v["user"]
      assert_equal v["token"], door.identify(u["id"], u["email"], u["name"], seconds: v["seconds"]), v["name"]
      assert_equal v["identity"], SiteDoor.verify_identity(v["secret"], v["token"], v["site"], now: v["now"]), v["name"]
    end
  end

  def test_redaction
    assert_operator V["redaction"].length, :>=, 8
    V["redaction"].each { |v| assert_equal v["output"], SiteDoor.redact(v["input"]), v["name"] }
  end

  def test_the_door_answers_every_case_as_written
    assert_operator V["door"]["cases"].length, :>=, 30
    door = SiteDoor::Door.new(site: SITE, secret: SECRET, key: KEY, url: false, now: -> { NOW })
    V["door"]["cases"].each do |c|
      status, _headers, body = door.door(c["body"], c["authorization"], TOOLS)
      assert_equal c["expect"]["status"], status, c["name"]
      if c["expect"].key?("json")
        assert_equal c["expect"]["json"], JSON.parse(body), c["name"]
      else
        assert_equal c["expect"]["body"], body, c["name"]
      end
    end
  end
end

class PortTest < Minitest::Test
  def setup
    @dir = Dir.mktmpdir("site-door-ruby-")
    @outbox = File.join(@dir, "deep", "outbox.jsonl")
  end

  def teardown = FileUtils.remove_entry(@dir)

  def test_send_is_pushed_signed_and_never_a_password_or_a_card
    r = Receiver.new
    door = SiteDoor::Door.new(site: SITE, secret: SECRET, key: KEY, url: r.url, outbox: @outbox)
    event = door.send_change("order", { id: "A-1002", status: "paid", total: "EXAMPLE 9.00", password: "never", cardNumber: "never", buyer: { email: "ana@example.com", sessionToken: "never" } })
    assert_equal [1, "order", "upsert", "A-1002", "order.updated", "order:A-1002"], event.values_at("v", "kind", "op", "id", "type", "subject")
    assert_equal 1, r.pushes.length
    push = r.pushes[0]
    assert push[:ok], "the receiver's own check takes the signature"
    assert_equal SITE, push[:headers]["x-site-door-site"]
    assert_equal "#{SITE}-#{event["seq"]}-#{event["seq"]}", push[:headers]["x-site-door-delivery"]
    assert_match(%r{\Asite-door-ruby/\d}, push[:headers]["user-agent"])
    refute_includes push[:raw], "never"
    assert_equal({ "email" => "ana@example.com" }, push[:events][0]["data"]["buyer"])
    assert_equal({ "waiting" => 0 }, door.flush)
    assert_equal 0o600, File.stat(@outbox).mode & 0o777
    status, _h, body = door.changes("0", nil, "Bearer #{KEY}")
    assert_equal [200, ["A-1002"], event["seq"]], [status, JSON.parse(body)["events"].map { |e| e["id"] }, JSON.parse(body)["next"]]
    assert_equal 401, door.changes("0", nil, "Bearer wrong-key-wrong-key-wrong")[0]
    assert_equal 401, door.changes("0", nil, nil)[0]
  ensure
    r&.close
  end

  def test_a_wrong_secret_or_a_receiver_that_is_down_leaves_the_change_waiting
    r = Receiver.new
    wrong = SiteDoor::Door.new(site: SITE, secret: "another-secret-not-real-0123456789", url: r.url, outbox: @outbox)
    wrong.send_change("order", { "id" => "A-1" }, push: false)
    got = wrong.flush
    assert_equal 1, got["waiting"]
    assert got["problem"].start_with?("The receiver refused the signature")
    refute_includes got["problem"], "another-secret"
    r.answer = 503
    right = SiteDoor::Door.new(site: SITE, secret: SECRET, url: r.url, outbox: @outbox)
    right.send_change("order", { "id" => "A-2" })
    assert_equal({ "waiting" => 2, "problem" => "The receiver answered 503. The changes wait in the outbox." }, right.flush)
    r.answer = 0
    assert_equal({ "waiting" => 0 }, right.flush)
    assert_equal %w[A-1 A-2], r.pushes.last[:events].map { |e| e["id"] }
    down = SiteDoor::Door.new(site: SITE, secret: SECRET, url: "http://127.0.0.1:9/hooks", outbox: @outbox, timeout: 2)
    down.send_change("order", { "id" => "A-3" })
    assert_equal({ "waiting" => 1, "problem" => "The receiver did not answer. The changes wait in the outbox." }, down.flush)
  ensure
    r&.close
  end

  def test_deletes_erasures_kinds_and_ids
    door = SiteDoor::Door.new(url: false, outbox: @outbox, now: -> { NOW })
    gone = door.send_change(:order, { id: 7, deleted: true, status: "paid" })
    assert_equal ["delete", "order.deleted", "7", { "id" => "7" }, "2026-01-01T00:00:00.000Z", NOW * 1_000_000], gone.values_at("op", "type", "id", "data", "at", "seq")
    erased = door.send_change("customer", { id: "u-9", erased: true, email: "ana@example.com", name: "Ana" })
    assert_equal ["erase", { "id" => "u-9", "email" => "ana@example.com" }, gone["seq"] + 1], erased.values_at("op", "data", "seq")
    [["Order", { id: 1 }], ["order", { id: "has space" }], ["order", {}], ["order", { id: "x\ny" }]].each do |kind, record|
      assert_raises(SiteDoor::Error) { door.send_change(kind, record) }
    end
    assert_equal({ "waiting" => 2 }, door.flush)
    File.write(@outbox, '{"v":1,"seq":', mode: "a")
    again = SiteDoor::Door.new(url: false, outbox: @outbox, key: KEY, now: -> { NOW - 100 })
    assert_equal erased["seq"] + 1, again.send_change("order", { id: "A-9" })["seq"], "a clock that went back does not reuse a number"
    assert_equal ["u-9"], JSON.parse(again.changes(gone["seq"].to_s, "1", "Bearer #{KEY}")[2])["events"].map { |e| e["id"] }
    assert_equal({ "waiting" => 3 }, again.flush, "the first event after a cut line is kept")
    assert_equal [400, 400], [again.changes("-1", nil, "Bearer #{KEY}")[0], again.changes("abc", nil, "Bearer #{KEY}")[0]]
    assert_equal({ "next" => 2_000_000_000_000_000, "events" => [] }, JSON.parse(again.changes("2000000000000000", nil, "Bearer #{KEY}")[2]))
  end

  def test_the_outbox_file_is_trimmed_as_it_grows_and_loses_nothing_unpushed
    door = SiteDoor::Door.new(url: false, outbox: @outbox, key: KEY, keep: 3)
    ids = -> { File.readlines(@outbox, chomp: true).map { |l| JSON.parse(l)["id"] } }
    sent = Array.new(6) { |i| door.send_change("order", { "id" => "A-#{i}" }) }
    assert_equal 6, ids.call.length, "up to twice keep, nothing is rewritten"
    sent << door.send_change("order", { "id" => "A-6" })
    assert_equal 7, ids.call.length, "nothing pushed yet: everything is kept past keep"
    File.write("#{@outbox}.pushed", sent[4]["seq"].to_s)
    sent << door.send_change("order", { "id" => "A-7" })
    assert_equal %w[A-5 A-6 A-7], ids.call, "the newest keep, and all that is not pushed"
    assert_equal 0o600, File.stat(@outbox).mode & 0o777
    refute File.exist?("#{@outbox}.tmp")
    assert_equal({ "waiting" => 3 }, door.flush)
    (8..11).each { |i| sent << door.send_change("order", { "id" => "A-#{i}" }) }
    assert_equal (5..11).map { |i| "A-#{i}" }, ids.call, "past twice keep, the unpushed are all kept"
    File.write("#{@outbox}.pushed", (10**17).to_s)
    sent << door.send_change("order", { "id" => "A-12" })
    assert_equal %w[A-10 A-11 A-12], ids.call, "all pushed: the file shrank to keep"
    sent << door.send_change("order", { "id" => "A-13" })
    sent << door.send_change("order", { "id" => "A-14" })
    assert sent.each_cons(2).all? { |a, b| b["seq"] > a["seq"] }, "numbers only grow across rewrites"
    again = SiteDoor::Door.new(url: false, outbox: @outbox, key: KEY, keep: 3, now: -> { NOW })
    assert_equal sent.last["seq"] + 1, again.send_change("order", { "id" => "A-15" })["seq"], "and after a restart with the clock behind"
    assert_equal %w[A-14 A-15], JSON.parse(again.changes(sent[-2]["seq"].to_s, nil, "Bearer #{KEY}")[2])["events"].map { |e| e["id"] }
    [0, -1, 1.5, true, "3"].each { |bad| assert_raises(SiteDoor::Error) { SiteDoor::Door.new(url: false, outbox: @outbox, keep: bad) } }
  end

  def test_options_say_what_is_missing_in_plain_words
    [{ site: "not a site" }, { secret: "short" }, { key: "short" }, { url: "http://receiver.example/hooks" }].each do |bad|
      assert_raises(SiteDoor::Error) { SiteDoor::Door.new(**bad) }
    end
    bare = SiteDoor::Door.new(url: false)
    assert_match(/SITE_DOOR_SITE is not set/, assert_raises(SiteDoor::Error) { bare.identify(1) }.message)
    assert_match(/SITE_DOOR_KEY is not set/, assert_raises(SiteDoor::Error) { bare.door("{}", nil, {}) }.message)
    door = SiteDoor::Door.new(site: SITE, secret: SECRET, url: false)
    assert_match(/at most ten minutes/, assert_raises(SiteDoor::Error) { door.identify(1, seconds: 601) }.message)
    assert_match(/needs the signed-in user's id/, assert_raises(SiteDoor::Error) { door.identify("") }.message)
    old = ENV.to_h
    begin
      ENV.update("SITE_DOOR_SITE" => SITE, "SITE_DOOR_SECRET" => SECRET, "SITE_DOOR_KEY" => KEY, "SITE_DOOR_OUTBOX" => @outbox)
      ENV.delete("SITE_DOOR_URL")
      env = SiteDoor::Door.new
      assert_equal 3, env.identify(1).split(".").length
      assert_equal @outbox, env.outbox
      assert_nil env.url
    ensure
      ENV.replace(old)
    end
  end

  def test_verifiers_refuse_what_they_should
    body = '{"events":[]}'
    good = SiteDoor.sign_body(SECRET, NOW, body)
    assert SiteDoor.verify_body(SECRET, NOW, body, good, now: NOW + 300)
    refute SiteDoor.verify_body(SECRET, NOW, body, good, now: NOW + 301)
    refute SiteDoor.verify_body(SECRET, NOW, body, good, now: NOW - 301)
    assert SiteDoor.verify_body(SECRET, NOW, body, good, now: NOW + 301, tolerance: 600)
    [[(NOW + 1).to_s, good], [nil, good], [NOW.to_s, nil], ["1e9", good], [NOW.to_s, good[3..]], [NOW.to_s, good.upcase], [true, good], ["#{NOW}\n", good], [NOW.to_s, "v1=#{"0" * 64}"]].each do |ts, sig|
      refute SiteDoor.verify_body(SECRET, ts, body, sig, now: NOW), [ts, sig].inspect
    end
    refute SiteDoor.verify_body("another-secret-not-real-0123456789", NOW, body, good, now: NOW)
    door = SiteDoor::Door.new(site: SITE, secret: SECRET, key: KEY, url: false, now: -> { NOW })
    token = door.identify(7, "Seven@Example.com", "Seven")
    who = { "id" => "7", "email" => "seven@example.com", "name" => "Seven" }
    assert_equal who, SiteDoor.verify_identity(SECRET, token, SITE, now: NOW + 599)
    assert_nil SiteDoor.verify_identity(SECRET, token, SITE, now: NOW + 600)
    assert_nil SiteDoor.verify_identity(SECRET, token, SITE, now: NOW - 61)
    assert_nil SiteDoor.verify_identity(SECRET, token, "another-shop", now: NOW)
    assert_nil SiteDoor.verify_identity("another-secret-not-real-0123456789", token, SITE, now: NOW)
    head, claims, = token.split(".")
    none = SiteDoor.b64('{"alg":"none","typ":"JWT"}')
    ["#{none}.#{claims}.", "#{head}.#{claims}", "", nil, 5, "a.b.c"].each { |bad| assert_nil SiteDoor.verify_identity(SECRET, bad, SITE, now: NOW), bad.inspect }
    assert_raises(SiteDoor::Error) { SiteDoor.sign_user(SECRET, SITE, "u-7\nadmin", "whoami") }
    meta = SiteDoor.sign_user(SECRET, SITE, "u-7", "whoami", name: "Ana", at: NOW)
    call = ->(m) { JSON.parse(door.door({ "jsonrpc" => "2.0", "id" => 1, "method" => "tools/call", "params" => { "name" => "whoami", "_meta" => m } }, "Bearer #{KEY}", TOOLS)[2]) }
    assert_equal({ "user" => { "id" => "u-7", "name" => "Ana" } }, call.(meta)["result"]["structuredContent"])
    assert_includes call.({ "site-door/user" => meta["site-door/user"].merge("name" => "Eve") })["error"]["message"], "not signed with this site's secret"
    [{ "id" => 7 }, { "at" => true }, { "at" => 1.5 }, { "v" => true }, { "v" => "1" }, { "name" => "a\nb" }, { "email" => 5 }, { "id" => "x" * 201 }].each do |change|
      assert_equal "The signed-in user on this call is not signed.", call.({ "site-door/user" => meta["site-door/user"].merge(change) })["error"]["message"], change.inspect
    end
    no_secret = SiteDoor::Door.new(key: KEY, url: false).door({ "jsonrpc" => "2.0", "id" => 1, "method" => "tools/call", "params" => { "name" => "whoami", "_meta" => meta } }, "Bearer #{KEY}", TOOLS)
    assert_equal(-32_001, JSON.parse(no_secret[2])["error"]["code"])
  end
end
