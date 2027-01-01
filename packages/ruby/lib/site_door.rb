# frozen_string_literal: true

# site-door for Ruby (Rails, Sinatra and any Ruby server): let AI agents use your existing backend through one small, signed door.
# The wire format is in SPEC.md; vectors.json holds the test vectors every port must pass.
#
#   door = SiteDoor::Door.new                      # reads SITE_DOOR_SITE, SITE_DOOR_SECRET, SITE_DOOR_KEY, SITE_DOOR_URL, SITE_DOOR_OUTBOX
#   door.identify(user.id, user.email, user.name)  # a short signed token that says who is signed in (HS256, ten minutes)
#   door.send_change("order", order)               # a change: kept in the outbox, pushed signed until the receiver has it
#   GET  /site-door/changes  => door.changes(since, limit, authorization)
#   POST /site-door/door     => door.door(body, authorization, tools)
#
# Each handler returns [status, headers, body] for any framework to send. No gems beyond Ruby's own: Ruby 3.1 or newer
# (openssl, json, net/http). Nothing here logs a secret, a signature or a person's data.
require "date"
require "json"
require "net/http"
require "openssl"
require "time"
require "tmpdir"
require "uri"

module SiteDoor
  VERSION = "0.1.0"
  # Keys never sent wherever they appear: passwords, cards, bank accounts, tokens, sessions, government ids, IP addresses.
  NEVER = /pass(word|wd|code)?\z|\Apwd\z|card|cvv|cvc|security.?code|iban|bic|swift|account.?(number|no)|routing|sort.?code|bank|token|secret|cookie|session|ssn|social.?security|passport|national.?id|tax.?(id|number)|government|driver.?licen|\Aip\z|ip.?addr|\Apin\z|salt|hash\z/i
  ID = %r{\A[A-Za-z0-9_.:@#/+-]{1,200}\z}
  KIND = /\A[a-z][a-z0-9_]{0,39}\z/
  SITE = /\A[A-Za-z0-9_-]{1,64}\z/
  CONTROL = /[\x00-\x1f]/
  IDENTIFY_MAX = 600
  USER_MAX_AGE = 300
  PROTOCOLS = %w[2025-11-25 2025-06-18 2025-03-26 2024-11-05].freeze
  DEFAULT_PROTOCOL = "2025-06-18"
  USER_META = "site-door/user"
  DROP = Object.new.freeze
  private_constant :DROP

  # One plain sentence for the developer of the website.
  class Error < StandardError; end
  # Raised by a door tool to refuse in plain words ("No order of yours by that number."); the words go back to the agent.
  class Refusal < StandardError; end

  module_function

  # base64url without padding, done with pack so the file needs no gem (base64 left Ruby's default gems in 3.4).
  def b64(raw) = [raw].pack("m0").tr("+/", "-_").delete("=")
  def unb64(text) = (text.tr("-_", "+/") + ("=" * (-text.length % 4))).unpack1("m0")
  def dump(value) = JSON.generate(value)

  # What leaves the server: every key matching NEVER dropped at any depth, text cut to 4,000 characters, lists and objects to
  # 500 entries, and anything nested deeper than six levels dropped (SPEC.md section 7).
  def redact(value)
    out = clean(value, 0)
    out.equal?(DROP) ? nil : out
  end

  def clean(value, depth)
    case value
    when Hash
      return DROP if depth > 6
      value.first(500).each_with_object({}) do |(k, v), out|
        next if k.to_s.match?(NEVER)
        c = clean(v, depth + 1)
        out[k.to_s] = c unless c.equal?(DROP)
      end
    when Array
      return DROP if depth > 6
      value.first(500).map { |v| clean(v, depth + 1) }.reject { |c| c.equal?(DROP) }
    when String then value[0, 4000]
    when Symbol then value.to_s[0, 4000]
    when Time, Date then value.iso8601
    when Float then value.finite? ? value : DROP
    when Integer, true, false, nil then value
    else value.respond_to?(:as_json) ? clean(value.as_json, depth) : value.to_s[0, 4000]
    end
  end

  # The signature on a push: "v1=" and the hex HMAC-SHA256 of "<timestamp>.<body>" with the site secret.
  def sign_body(secret, timestamp, body)
    "v1=#{OpenSSL::HMAC.hexdigest("SHA256", secret, "#{Integer(timestamp)}.".b + body.to_s.b)}"
  end

  # Checks a push: the signature over the exact bytes received, and a timestamp within `tolerance` seconds of now.
  def verify_body(secret, timestamp, body, signature, now: nil, tolerance: 300)
    return false unless (timestamp.is_a?(Integer) || timestamp.is_a?(String)) && timestamp.to_s.match?(/\A[0-9]{1,12}\z/)
    return false unless signature.is_a?(String) && signature.match?(/\Av1=[0-9a-f]{64}\z/)
    t = timestamp.to_i
    return false if ((now || Time.now.to_f) - t).abs > tolerance
    OpenSSL.fixed_length_secure_compare(sign_body(secret, t, body), signature)
  end

  # The text that is signed for a user on a door call: seven lines, "v1" first (SPEC.md section 4).
  def user_canonical(site, id, email, name, tool, at)
    parts = ["v1", site, id.to_s, email.to_s, name.to_s, tool, Integer(at).to_s]
    raise Error, "A signed user's fields may not hold line breaks or other control characters." if parts.any? { |p| p.match?(CONTROL) }
    parts.join("\n")
  end

  def user_signature(secret, site, id, email, name, tool, at)
    OpenSSL::HMAC.hexdigest("SHA256", secret, user_canonical(site, id, email, name, tool, at))
  end

  # For the caller's side (the agent platform): the `_meta` to put on a tools/call made for a signed-in user.
  def sign_user(secret, site, id, tool, email: nil, name: nil, at: nil)
    at = (at || Time.now).to_i
    user = { "v" => 1, "site" => site, "id" => id.to_s }
    user["email"] = email if email && !email.empty?
    user["name"] = name if name && !name.empty?
    { USER_META => user.merge("tool" => tool, "at" => at, "signature" => user_signature(secret, site, id, email, name, tool, at)) }
  end

  # For the receiver's side: checks a token made by identify and says who it is for ({ "id", "email"?, "name"? }), or nil.
  def verify_identity(secret, token, site, now: nil)
    return nil unless token.is_a?(String) && token.bytesize <= 4096
    parts = token.split(".", -1)
    return nil unless parts.length == 3
    head, body, sig = parts
    want = b64(OpenSSL::HMAC.digest("SHA256", secret, "#{head}.#{body}"))
    return nil unless want.bytesize == sig.bytesize && OpenSSL.fixed_length_secure_compare(want, sig)
    header, claims = [head, body].map { |part| JSON.parse(unb64(part).force_encoding("UTF-8")) }
    return nil unless header.is_a?(Hash) && header["alg"] == "HS256" && claims.is_a?(Hash)
    now ||= Time.now.to_f
    sub, iat, exp = claims.values_at("sub", "iat", "exp")
    return nil unless claims["site"] == site && sub.is_a?(String) && !sub.empty? && sub.length <= 200
    return nil unless iat.is_a?(Integer) && exp.is_a?(Integer)
    return nil if exp <= now || iat > now + 60 || exp - iat > IDENTIFY_MAX || exp <= iat
    who = { "id" => sub }
    who["email"] = claims["email"] if claims["email"].is_a?(String) && !claims["email"].empty?
    who["name"] = claims["name"] if claims["name"].is_a?(String) && !claims["name"].empty?
    who
  rescue JSON::ParserError, ArgumentError
    nil
  end

  def json(status, body, headers = {})
    [status, { "Content-Type" => "application/json; charset=utf-8", "Cache-Control" => "no-store" }.merge(headers), body.nil? ? "" : dump(body)]
  end

  class Door
    attr_reader :site, :url, :outbox

    # url: the receiver's full https address for pushes (env SITE_DOOR_URL); unset or false pushes nothing.
    # outbox: the path of the outbox file (env SITE_DOOR_OUTBOX; a file in the temp folder unless given: set it).
    # now: something that answers call with the time in seconds, for tests. timeout: seconds a push may take.
    # keep: once the outbox file holds more than twice this many events, it is rewritten to the newest keep (and all not yet pushed).
    def initialize(site: nil, secret: nil, key: nil, url: nil, outbox: nil, now: nil, timeout: 15, keep: 10_000)
      env = ->(name) { (v = ENV[name].to_s.strip).empty? ? nil : v }
      @site = site || env.("SITE_DOOR_SITE")
      @secret = secret || env.("SITE_DOOR_SECRET")
      @key = key || env.("SITE_DOOR_KEY")
      @url = url == false ? nil : (url || env.("SITE_DOOR_URL")).to_s.sub(%r{/+\z}, "")
      @url = nil if @url && @url.empty?
      @outbox = outbox || env.("SITE_DOOR_OUTBOX") || File.join(Dir.tmpdir, "site-door-outbox.jsonl")
      @now = now || -> { Time.now.to_f }
      @timeout = timeout
      raise Error, "keep is how many events the outbox file keeps: a whole number from 1." unless keep.is_a?(Integer) && keep >= 1
      @keep = keep
      raise Error, 'SITE_DOOR_SITE may have only letters, digits, "_" and "-" (up to 64).' if @site && !@site.match?(SITE)
      raise Error, "SITE_DOOR_SECRET is too short: make it at least 16 random characters." if @secret && @secret.length < 16
      raise Error, "SITE_DOOR_KEY is too short: make it at least 16 random characters." if @key && @key.length < 16
      raise Error, "SITE_DOOR_URL must be an https address (http only for a receiver on this machine)." if @url && !@url.match?(%r{\Ahttps://|\Ahttp://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(/|\z)})
    end

    # A short signed token that says who is signed in: a JWT, HS256 with the site secret, ten minutes at most.
    def identify(user_id, email = nil, name = nil, seconds: IDENTIFY_MAX)
      need(:site, "identify")
      need(:secret, "identify")
      id = user_id.to_s.strip
      raise Error, "identify needs the signed-in user's id." if id.empty? || id.length > 200
      raise Error, "identify makes tokens that last at most ten minutes (600 seconds); make a new one for each page." unless seconds.positive? && seconds <= IDENTIFY_MAX
      iat = @now.call.to_i
      claims = { "site" => @site, "sub" => id, "iat" => iat, "exp" => iat + [1, seconds.to_i].max }
      claims["name"] = name.to_s[0, 80] if name && !name.to_s.empty?
      claims["email"] = email.to_s.strip.downcase if email && !email.to_s.empty?
      head = SiteDoor.b64('{"alg":"HS256","typ":"JWT"}')
      body = SiteDoor.b64(SiteDoor.dump(claims))
      "#{head}.#{body}.#{SiteDoor.b64(OpenSSL::HMAC.digest("SHA256", @secret, "#{head}.#{body}"))}"
    end

    # A change: kept in the outbox, then pushed signed. A push that fails waits there and goes with the next one. The push happens
    # inside this call; pass push: false and call flush from a job to keep it out of the request.
    def send_change(kind, record, type: nil, subject: nil, push: true)
      if @url
        need(:site, "send_change")
        need(:secret, "send_change")
      end
      kind = kind.to_s
      raise Error, 'send_change takes a kind in small letters, digits and "_" (up to 40), such as "order".' unless kind.match?(KIND)
      record = (record.respond_to?(:as_json) ? record.as_json : record.to_h).transform_keys(&:to_s)
      id = record["id"].to_s.strip
      raise Error, "send_change(\"#{kind}\", record) needs the record's id: up to 200 letters, digits and _.:@#/+-." unless id.match?(ID)
      now = @now.call
      at = Time.at(now).utc.iso8601(3)
      erased = record.delete("erased") == true
      deleted = record.delete("deleted") == true
      op = erased ? "erase" : deleted ? "delete" : "upsert"
      data = if op == "upsert"
        SiteDoor.redact(record.merge("id" => id, "updatedAt" => record["updatedAt"] || at))
      else
        SiteDoor.redact({ "id" => id, "email" => record["email"], "updatedAt" => record["updatedAt"] }.compact)
      end
      event = nil
      require "fileutils"
      FileUtils.mkdir_p(File.dirname(@outbox))
      locked do |f|
        list = events
        last = list.map { |e| e["seq"] }.max || 0
        event = { "v" => 1, "seq" => [last + 1, (now * 1e6).to_i].max, "at" => at, "type" => type || "#{kind}.#{{ "upsert" => "updated", "delete" => "deleted", "erase" => "erased" }[op]}",
                  "subject" => subject || "#{kind}:#{id}", "kind" => kind, "op" => op, "id" => id, "data" => data }
        # A line cut short by a crash is ended first, or this event would be written onto it and lost.
        cut = f.size.positive? && f.pread(1, f.size - 1) != "\n"
        f.write("#{"\n" if cut}#{SiteDoor.dump(event)}\n")
        f.flush
        list << event
        rewrite(list) if list.length > 2 * @keep
        f.flock(File::LOCK_UN)
      end
      flush if @url && push
      event
    end

    # Pushes what waits (at most 100 at a time); says how many are still waiting and why, when they are.
    def flush
      return { "waiting" => waiting(pushed_to).length } unless @url
      need(:site, "flush")
      need(:secret, "flush")
      loop do
        from = pushed_to
        batch = waiting(from).first(100)
        return { "waiting" => 0 } if batch.empty?
        body = SiteDoor.dump({ "events" => batch })
        t = @now.call.to_i
        status = post(body, { "Content-Type" => "application/json", "User-Agent" => "site-door-ruby/#{VERSION}", "X-Site-Door-Site" => @site, "X-Site-Door-Timestamp" => t.to_s,
                              "X-Site-Door-Signature" => SiteDoor.sign_body(@secret, t, body), "X-Site-Door-Delivery" => "#{@site}-#{batch.first["seq"]}-#{batch.last["seq"]}" })
        unless status.between?(200, 299)
          problem = if status.zero? then "The receiver did not answer. The changes wait in the outbox."
                    elsif status == 401 then "The receiver refused the signature: check SITE_DOOR_SECRET and this server's clock. The changes wait in the outbox."
                    else "The receiver answered #{status}. The changes wait in the outbox."
                    end
          return { "waiting" => waiting(from).length, "problem" => problem }
        end
        File.write("#{@outbox}.pushed.tmp", batch.last["seq"].to_s)
        File.rename("#{@outbox}.pushed.tmp", "#{@outbox}.pushed")
      end
    end

    # GET /site-door/changes?since=&limit= with "Authorization: Bearer <SITE_DOOR_KEY>": { next, events }, oldest first.
    def changes(since, limit, authorization)
      need(:key, "changes")
      return wrong_key unless key_ok?(authorization)
      since = Float(since.nil? || since.to_s.empty? ? 0 : since, exception: false)
      return SiteDoor.json(400, { "error" => "since must be a number from 0 (the next value of the last answer)." }) if since.nil? || !since.finite? || since.negative?
      limit = Integer(limit.to_s, exception: false)
      limit = limit && limit >= 1 ? [limit, 1000].min : 500
      list = events.select { |e| e["seq"] > since }.first(limit)
      SiteDoor.json(200, { "next" => list.empty? ? since.to_i : list.last["seq"], "events" => list })
    end

    # POST /site-door/door: your own actions as MCP tools (the Model Context Protocol over HTTP, JSON-RPC 2.0). tools maps a name to
    # { description:, input: (JSON Schema), who: "user" | "team" | "both", run: ->(args, ctx) }; ctx has :user (a signed-in user of the
    # website, signed by the caller) or :team true (no user on the call: the business itself).
    def door(body, authorization, tools, name: "website", version: "1.0")
      need(:key, "door")
      return wrong_key unless key_ok?(authorization)
      rpc = ->(i, result) { SiteDoor.json(200, { "jsonrpc" => "2.0", "id" => i, "result" => result }) }
      fail = ->(i, code, message) { SiteDoor.json(200, { "jsonrpc" => "2.0", "id" => i, "error" => { "code" => code, "message" => message } }) }
      tool_error = ->(i, message) { rpc.(i, { "isError" => true, "content" => [{ "type" => "text", "text" => message }] }) }
      msg = body
      if body.is_a?(String)
        begin
          msg = JSON.parse(body)
        rescue JSON::ParserError
          return fail.(nil, -32_700, "The request is not JSON.")
        end
      end
      return fail.(msg.is_a?(Hash) ? msg["id"] : nil, -32_600, "The request is not a JSON-RPC 2.0 call.") unless msg.is_a?(Hash) && msg["jsonrpc"] == "2.0" && msg["method"].is_a?(String)
      return [202, {}, ""] if msg["id"].nil?
      i = msg["id"]
      params = msg["params"].is_a?(Hash) ? msg["params"] : {}
      tools = tools.transform_keys(&:to_s)
      case msg["method"]
      when "initialize"
        asked = params["protocolVersion"]
        rpc.(i, { "protocolVersion" => PROTOCOLS.include?(asked) ? asked : DEFAULT_PROTOCOL, "capabilities" => { "tools" => { "listChanged" => false } }, "serverInfo" => { "name" => name, "version" => version } })
      when "ping" then rpc.(i, {})
      when "tools/list"
        rpc.(i, { "tools" => tools.map { |n, t| { "name" => n, "description" => t[:description].to_s[0, 1000], "inputSchema" => t[:input] || { "type" => "object", "properties" => {} } } } })
      when "tools/call"
        tool = params["name"]
        return fail.(i, -32_602, "The door has no tool named #{tool.is_a?(String) && !tool.empty? ? tool[0, 80] : "(none)"}.") unless tool.is_a?(String) && tools.key?(tool)
        meta = params["_meta"].is_a?(Hash) ? params["_meta"] : {}
        user, refused = user_of(meta[USER_META], tool)
        return fail.(i, -32_001, refused) if refused
        who = (tools[tool][:who] || "both").to_s
        return tool_error.(i, "This needs a signed-in user of the website.") if who == "user" && !user
        return tool_error.(i, "Only the business can do that, not a signed-in user.") if who == "team" && user
        args = params["arguments"].is_a?(Hash) ? params["arguments"] : {}
        begin
          result = tools[tool][:run].call(args, { user: user, team: user.nil?, tool: tool })
          value = SiteDoor.redact(result.nil? ? { "ok" => true } : result)
          rpc.(i, { "content" => [{ "type" => "text", "text" => SiteDoor.dump(value) }] }.merge(value.is_a?(Hash) ? { "structuredContent" => value } : {}))
        rescue Refusal, Error => e
          tool_error.(i, e.message[0, 500])
        rescue StandardError
          tool_error.(i, "The website could not do that just now.")
        end
      else fail.(i, -32_601, "The door does not know #{msg["method"][0, 60]}.")
      end
    end

    private

    def need(what, why)
      raise Error, "SITE_DOOR_SITE is not set: #{why} needs this site's id." if what == :site && !@site
      raise Error, "SITE_DOOR_SECRET is not set: #{why} needs the shared signing secret." if what == :secret && !@secret
      raise Error, "SITE_DOOR_KEY is not set: #{why} needs the key callers send (any long random text; give the caller the same)." if what == :key && !@key
    end

    def key_ok?(authorization)
      # The scheme is required: a bare key without "Bearer " is refused (SPEC.md section 2).
      got = authorization.to_s[/\ABearer\s+(\S.*)\z/mi, 1].to_s.strip
      !@key.nil? && !got.empty? && got.bytesize == @key.bytesize && OpenSSL.fixed_length_secure_compare(got, @key)
    end

    def wrong_key
      SiteDoor.json(401, { "error" => "Wrong key. Call this with the key the website was given (SITE_DOOR_KEY) as a Bearer token." }, { "WWW-Authenticate" => 'Bearer realm="site-door"' })
    end

    def events
      return [] unless File.exist?(@outbox)
      File.readlines(@outbox, encoding: "UTF-8").filter_map do |line|
        e = begin
          JSON.parse(line)
        rescue JSON::ParserError
          nil # a line cut short by a crash
        end
        e if e.is_a?(Hash) && e["seq"].is_a?(Integer)
      end
    end

    # The outbox file, open for appending and locked. A rewrite by another process replaces the file while this one waits for the
    # lock, so the lock is only kept once it is on the file that is at the path now.
    def locked
      loop do
        f = File.open(@outbox, File::RDWR | File::CREAT | File::APPEND, 0o600)
        begin
          f.flock(File::LOCK_EX)
          here = File.stat(@outbox)
          mine = f.stat
          return yield(f) if here.dev == mine.dev && here.ino == mine.ino
        rescue Errno::ENOENT
          nil
        ensure
          f.close
        end
      end
    end

    # Rewrites the outbox file (under its lock) to the newest keep events and every event not yet pushed.
    def rewrite(list)
      pushed = pushed_to
      waiting = list.index { |e| e["seq"] > pushed } || list.length
      kept = list.drop([0, [list.length - @keep, waiting].min].max)
      File.open("#{@outbox}.tmp", File::WRONLY | File::CREAT | File::TRUNC, 0o600) do |t|
        t.chmod(0o600)
        t.write(kept.map { |e| "#{SiteDoor.dump(e)}\n" }.join)
      end
      File.rename("#{@outbox}.tmp", @outbox)
    end

    def pushed_to = File.exist?("#{@outbox}.pushed") ? File.read("#{@outbox}.pushed").strip.to_i : 0
    def waiting(from) = events.select { |e| e["seq"] > from }

    def post(body, headers)
      uri = URI(@url)
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = uri.scheme == "https"
      http.open_timeout = http.read_timeout = @timeout
      req = Net::HTTP::Post.new(uri, headers)
      req.body = body
      http.request(req).code.to_i
    rescue StandardError
      0
    end

    # Who a call is for: none is the business; a site-door/user must be signed with the site secret, for this site and tool, within five minutes.
    def user_of(u, tool)
      return [nil, nil] if u.nil?
      return [nil, "This door cannot check signed users: SITE_DOOR_SITE and SITE_DOOR_SECRET are not set on the website's server."] unless @secret && @site
      unsigned = [nil, "The signed-in user on this call is not signed."]
      return unsigned unless u.is_a?(Hash)
      id, at, sig = u.values_at("id", "at", "signature")
      email = u.fetch("email", "")
      name = u.fetch("name", "")
      return unsigned unless u["v"].is_a?(Integer) && u["v"] == 1 && sig.is_a?(String) && sig.match?(/\A[0-9a-f]{64}\z/) && id.is_a?(String) && !id.empty? && at.is_a?(Integer)
      return unsigned unless email.is_a?(String) && name.is_a?(String) && id.length <= 200 && email.length <= 320 && name.length <= 256 && !(id + email + name).match?(CONTROL)
      return [nil, "The signed-in user on this call is for another site."] unless u["site"] == @site
      return [nil, "The signed-in user on this call was signed for another tool."] unless u["tool"] == tool
      return [nil, "The signed-in user on this call was signed more than five minutes ago."] if (@now.call - at).abs > USER_MAX_AGE
      return [nil, "The signed-in user on this call is not signed with this site's secret."] unless OpenSSL.fixed_length_secure_compare(SiteDoor.user_signature(@secret, @site, id, email, name, tool, at), sig)
      user = { "id" => id }
      user["email"] = email unless email.empty?
      user["name"] = name unless name.empty?
      [user, nil]
    end
  end

  # Rails: include in a controller for its two actions (changes, door) and define site_door_tools in it. See the README.
  module Rails
    def changes = site_door_answer(site_door.changes(params[:since], params[:limit], request.headers["Authorization"]))
    def door = site_door_answer(site_door.door(request.raw_post, request.headers["Authorization"], site_door_tools))

    private

    def site_door = (@site_door ||= SiteDoor::Door.new)

    def site_door_answer(got)
      status, headers, body = got
      headers.each { |k, v| response.headers[k] = v }
      render body: body, status: status, content_type: headers["Content-Type"] || "application/json"
    end
  end
end
