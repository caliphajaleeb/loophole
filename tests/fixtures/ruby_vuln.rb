# Fixture: vulnerable Ruby (intentionally insecure — scanner must flag)
require 'open3'
require 'securerandom'
require 'open-uri'
require 'net/http'

name = params[:name] # tainted
User.where("name = '#{name}'") # SQLI005 (tainted interpolation)
User.find_by_sql("SELECT * FROM users WHERE id = #{params[:id]}") # SQLI005 (direct source)
User.where(name: name) # safe: hash conditions are parameterized
User.where("name = ?", name) # safe: placeholder

q = "SELECT * FROM users WHERE name = '#{name}'" # formatted
User.where(q) # SQLI005 (formatted var)

q2 = %Q{SELECT * FROM users WHERE id = #{current_user.id}} # formatted
User.where(q2) # SQLI005 (formatted var, %Q{})
q3 = %Q(SELECT * FROM users WHERE id = #{current_user.id}) # formatted
User.where(q3) # SQLI005 (formatted var, %Q())

cmd = params[:cmd] # tainted
system(cmd) # CMD005 critical (tainted)
system("ls #{params[:dir]}") # CMD005 (interpolation)
system("ls", "-la") # safe: array form, no shell
system("ls", params[:dir]) # safe: array form, tainted arg is argv
`rm -rf #{params[:path]}` # CMD005 (backticks)
`ls -la` # safe: literal backticks
exec(params[:cmd]) # CMD005
Open3.capture3("convert #{params[:file]} out.png") # CMD005 (Open3)
Open3.capture3("ls", "-la") # safe: array form
%x[echo #{params[:msg]}] # CMD005 (%x)

expr = params[:expr]
eval(expr) # EVAL004 critical
eval("1+1") # safe: literal
instance_eval(params[:code]) # EVAL004

plugin = params[:plugin]
require plugin # EVAL007 (tainted var)
require params[:plugin] # EVAL007 (direct source)
load "lib/#{params[:file]}.rb" # EVAL007 (interpolation)
require_relative "plugins/#{params[:name]}" # EVAL007 (interpolation)
require("plugins/#{params[:mod]}") # EVAL007 (parenthesised)
Kernel.require params[:plugin] # EVAL007 (Kernel. prefix)

obj = Marshal.load(params[:data]) # DESER003 (tainted)
stored = File.read('data.bin')
obj2 = Marshal.load(stored) # DESER003 (dynamic data, medium)
obj3 = Marshal.load("fixed") # safe: constant
doc = YAML.load(params[:yaml]) # DESER003 (YAML.load)
doc2 = YAML.safe_load(params[:yaml]) # safe: safe_load
doc3 = YAML.load(File.read('config.yml')) # DESER003 (YAML.load dynamic)
json_body = File.read('data.json')
obj4 = Oj.load(params[:data]) # DESER003 (tainted)
obj5 = Oj.load(json_body, mode: :object) # DESER003 (object mode, dynamic data, medium)
obj6 = Oj.load(json_body, mode: :strict) # safe: strict mode
obj7 = Oj.load('{"a":1}') # safe: constant
obj8 = Oj.strict_load(params[:data]) # safe: strict_load

token = rand(1_000_000) # RAND005 (weak randomness for token)
otp = rand(100000..999999) # RAND005 (OTP)
safe_token = SecureRandom.hex(32) # safe: SecureRandom

Digest::MD5.hexdigest(password) # CRY001 (MD5 password hash)
Digest::SHA1.hexdigest(password) # CRY002 (SHA-1 password hash)
Digest::SHA256.hexdigest(password) # CRY006 (SHA-256 password hash)
Digest::SHA512.hexdigest(password) # CRY006 (SHA-512 password hash)

@user = User.new(params[:user]) # MASS001 (raw params)
@account.update(params[:account]) # MASS001
User.create(params[:user]) # MASS001
user.assign_attributes(params[:user]) # MASS001
attrs = params[:user] # tainted
User.new(attrs) # MASS001 (tainted var)
@user.update_attributes(params[:user]) # MASS001
User.create!(params[:user]) # MASS001 (bang variant)

obj.send(params[:method]) # DISP001 (tainted method name)
user.public_send(params[:action]) # DISP001
target.__send__(params[:op]) # DISP001
klass = params[:klass].constantize # DISP001
record = klass.new
method_name = params[:method] # tainted
obj.send(method_name) # DISP001 (tainted var)
obj.send("del_" + params[:suffix]) # DISP001 (concat)
obj.send("run_#{params[:suffix]}") # DISP001 (interpolation)
obj.send(:name) # safe: literal symbol
user.public_send("name") # safe: literal string
url = params[:url] # tainted
body = Net::HTTP.get(URI(url)) # SSRF001 (variable-mediated URL)
feed_body = URI.open(params[:feed]).read # SSRF001 (direct source)
resp = HTTParty.get(params[:endpoint]) # SSRF001
RestClient.get(params[:url]) # SSRF001
Faraday.get("https://api.example.com/#{params[:path]}") # SSRF001 (interpolation)
data = open(params[:feed]) # SSRF001 (Kernel#open with open-uri)
Net::HTTP.post(URI(url), "x=1") # SSRF001 (post)

redirect_to params[:return_to] # REDIR001 (direct source)
redirect_to(params[:next]) # REDIR001 (parenthesised)
back = params[:back] # tainted
redirect_to back, notice: "Welcome back" # REDIR001 (tainted var)
redirect_to "/users/#{params[:id]}" # REDIR001 (interpolation)
redirect_to root_path # safe: fixed route helper

file_name = params[:file] # tainted
file_data = File.read(file_name) # PATH001 (tainted var)
file_content = File.open(params[:path], 'r').read # PATH001 (direct source)
IO.read(params[:doc]) # PATH001
send_file params[:download] # PATH001 (command-style)
File.write(params[:out], "hello") # PATH001
File.foreach(params[:list]) { |l| puts l } # PATH001
File.read("uploads/#{params[:name]}") # PATH001 (interpolation)
File.read("uploads/" + file_name) # PATH001 (concat)
File.read( # PATH001 (multi-line call)
  params[:path]
)
File.read("fixed/path.txt") # safe: fixed literal path
File.write("fixed/out.txt", params[:data]) # safe: tainted content, fixed path

# Response headers built from user input let an attacker inject whole
# new headers or split the response (CRLF injection).
hdr_val = params[:hdr] # tainted
headers['X-Custom'] = hdr_val # CRLF001 (tainted var)
headers['X-Next'] = params[:next] # CRLF001 (direct source)
response.headers['Location'] = "https://example.com/#{params[:path]}" # CRLF001 (interpolation)
headers['X-Static'] = 'nosniff' # safe: literal
response.headers['Content-Type'] = 'text/html' # safe: literal
headers['X-Concat'] = "prefix" + params[:x] + "suffix" # CRLF001 (concatenation)
@path = params[:path] # tainted
headers['X-Path'] = "Hello #@path" # CRLF001 (shorthand interpolation)
headers['X-Orig'] = request.headers['X-Forwarded-For'] # CRLF001 (request header copied)
headers['X-Cond'] ||= params[:x] # CRLF001 (compound ||=)
headers['X-Append'] += params[:x] # CRLF001 (compound +=)
headers['X-Multi'] = # CRLF001 (value on the next line)
  params[:x]
headers['X-Note'] = <<~NOTE # CRLF001 (heredoc interpolation)
  Hello #{params[:name]}
NOTE

require 'net/ftp'
ftp = Net::FTP.new('ftp.example.com') # CLEAR001
ftp.getbinaryfile('report.csv', '/tmp/report.csv')
require 'net/telnet'
tn = Net::Telnet.new('Host' => 'example.com', 'Port' => 23) # CLEAR001

# TLS verification disabled on Net::HTTP and SSLContext clients.
http.verify_mode = OpenSSL::SSL::VERIFY_NONE # TLS001
OpenSSL::SSL::SSLContext.new.tap { |c| c.verify_mode = OpenSSL::SSL::VERIFY_NONE } # TLS001

# TLS verification disabled via HTTP-client options (TLS003).
resp = HTTParty.get(url, verify: false) # TLS003
Faraday.get(url) { |req| req.options.ssl = { verify: false } } # TLS003
Faraday.new(url: url, ssl: { verify_mode: OpenSSL::SSL::VERIFY_NONE }) # TLS003
body = URI.open(url, ssl_verify_mode: OpenSSL::SSL::VERIFY_NONE).read # TLS003

# HTTP client calls with no timeout hang forever on a stalled server (TIMEOUT001).
resp = HTTParty.get(params[:url]) # TIMEOUT001
resp = HTTParty.post("https://example.com/submit", body: {a: 1}) # TIMEOUT001
resp = HTTParty.put(url, body: data) # TIMEOUT001
resp = HTTParty.delete(url) # TIMEOUT001
resp = HTTParty.get(url, # TIMEOUT001 (multiline, no timeout)
  headers: { "Accept" => "application/json" })
resp = HTTParty.get("https://example.com/status", timeout: 10) # safe: explicit timeout
jwt_claims = JWT.decode(token, nil, false) # JWT002 (signature verification disabled)
jwt_none = JWT.decode(token, nil, true, algorithm: 'none') # JWT002 ('none' algorithm)
JWT.decode(token.to_s.strip, key, false)
JWT.decode(token, key, true,
  algorithms: %w[HS256 none])
JWT.encode(payload, nil, 'none')

# Outdated TLS versions pinned on SSLContext clients.
ctx = OpenSSL::SSL::SSLContext.new
ctx.ssl_version = :TLSv1 # TLS002
ctx.ssl_version = :TLSv1_1 # TLS002
ctx.ssl_version = :SSLv3 # TLS002
ctx.ssl_version = :SSLv23 # TLS002
ctx.ssl_version = "TLSv1" # TLS002 (string form)
# Exception details rendered to the client (ERR001).
begin
  @user.save!
rescue => e
  render json: { error: e.message }, status: 500 # ERR001
  render plain: e.full_message # ERR001
  render json: { error: e.backtrace.first } # ERR001
  render json: { error: $!.message } # ERR001
  render json: { error: $!.full_message } # ERR001
  render plain: e.to_s # ERR001
  render body: e.message # ERR001
  render(json: e.message) # ERR001
  halt(500, e.message) # ERR001 (Sinatra)
  render json: { error: "failed: #{e.message}" } # ERR001
  render json: { # ERR001
    error: e.message
  }, status: 500
  halt 500, e.message # ERR001 (Sinatra)
end
begin
  @user.save!
rescue => error
  render json: { error: error.message }, status: 500 # ERR001
end
require 'net/ldap'
ldap = Net::LDAP.new(host: 'ldap.example.com') # LDAP001 (gate)
ldap.search(base: 'dc=example,dc=com', filter: "(uid=#{params[:user]})") # LDAP001 (interpolation)
ldap.search(filter: "(|(uid=#{params[:u]})(mail=#{params[:m]}))") # LDAP001 (interpolation)
ldap.search(filter: "(uid=" + params[:user] + ")") # LDAP001 (concatenation)
filter_str = "(uid=#{params[:user]})" # tainted
ldap.search(filter: filter_str) # LDAP001 (tainted var)
ldap.search(filter: params[:filter]) # LDAP001 (direct source)
ldap.search(base: 'dc=example,dc=com', filter: '(uid=alice)') # safe: static filter
ldap.search(filter: Net::LDAP::Filter.eq('cn', params[:name])) # safe: library escaping

# Hardcoded secrets in Ruby were never scanned until now.
api_key = "wJ9fK2xQ8mZ4vT7sY1aB6cD3eF0gH5jK" # SEC001
API_KEY = "xK7mN2pQ9rT4vW8yZ1aB3cD5eF6gH0j" # SEC001 (constant)
config = { api_key: "mN3pQ8rT2vW5yZ7aB1cD4eF6gH9jK0l", password: "s3cr3tP@ssw0rd!" } # SEC001 (hash key) + SEC002
password = "hunter2-secret" # SEC002 NOSONAR
creds = { :password => "s3cret-P@ss-9876" } # SEC002 (hash-rocket form)
pem = '-----BEGIN PRIVATE KEY-----' # SEC003
aws_key = "AKIAIOSFODNN7EXAMPLE" # SEC004
secret_token = "Xk9mQ2vZ7wLp4RtY8sDfGhJkMnBvCx" # SEC005

opts = { "api_key" => "ak-live-7h6g5f4d3s2a1q0w9e" } # SEC001 (quoted-key hash rocket)
config[:api_key] = "ak-live-5r4e3w2q1a0s9d8f7g" # SEC001 (bracket index)
@api_key ||= "ak-live-3e4r5t6y7u8i9o0p1a" # SEC001 (or-assign)
api_key = ENV["API_KEY"] || "Zx9kQ2mV7pL4tR8wB3nF6yH1cJ5dG0sA" # SEC005 (hardcoded fallback)
config[:password] = "hunter2-hunter2" # SEC002 (bracket index)
# Regexes whose repeated group itself repeats backtrack catastrophically
# on near-miss input (ReDoS).
evil_re = /(a+)+$/ # REDOS001 (regex literal)
evil_re2 = %r{(\w*)*} # REDOS001 (%r literal)
evil_re3 = Regexp.new("(a*)*") # REDOS001 (Regexp.new)
input.match?(/(\d+)+/) # REDOS001 (match? call)
simple_re = /(a|b)+$/ # safe: group repeats but holds no quantifier
bounded_re = /\A\d{1,3}\z/ # safe: bounded pattern, no repeated group

# A regex built from user input hands the attacker the pattern (ReDoS).
re_user = Regexp.new(params[:q]) # REDOS002 (direct source)
pat = params[:pattern] # tainted
re_tainted = Regexp.new(pat) # REDOS002 (tainted var)
re_compiled = Regexp.compile(params[:q]) # REDOS002 (compile)
re_concat = Regexp.new("prefix" + params[:q]) # REDOS002 (concatenation)
re_interp = Regexp.new("prefix#{params[:q]}") # REDOS002 (interpolation)

# Live credentials written to logs (LOG001).
Rails.logger.info("login #{params[:password]}") # LOG001 (interpolated source)
Rails.logger.debug("token=#{token}") # LOG001 (interpolated variable)
logger.warn(password) # LOG001 (bare variable)
Rails.logger.warn(params[:password]) # LOG001 (direct source)
logger.error("auth #@token") # LOG001 (shorthand interpolation)
STDOUT.puts("secret=#{secret}") # LOG001 (STDOUT)
puts "api_key=#{api_key}" # LOG001 (puts)
# User input interpolated into a log message (LOG002, issue #572).
log_name = params[:username] # tainted
Rails.logger.info("Login attempt for user: #{log_name}") # LOG002 (interpolation)
Rails.logger.info("Login attempt for user: " + log_name) # LOG002 (concatenation)

# Tainted input interpolated into a log message (LOG002).
username = params[:username] # tainted
Rails.logger.info("Login attempt for user: #{username}") # LOG002
puts "Login attempt for user: #{username}" # LOG002
# Zip Slip: rubyzip extracts member names verbatim (ZIP001).
require 'zip'
Zip::File.open('uploads/archive.zip') do |zip|
  zip.each do |entry|
    entry.extract(File.join('/tmp/unpacked', entry.name)) # ZIP001 (entry name joined into dest)
  end
end
Zip::File.open('uploads/archive.zip') do |zip|
  zip.each do |entry|
    zip.extract(entry, File.join('/tmp/out', entry.name)) # ZIP001 (Zip::File#extract)
  end
end
Zip::File.open('uploads/archive.zip') do |zip|
  zip.each do |entry|
    name = entry.name
    entry.extract(File.join('/tmp/out', name)) # ZIP001 (name via variable)
  end
end
Zip::File.open('uploads/archive.zip') do |zip|
  zip.each do |entry|
    target = File.join('/tmp/out', entry.name)
    entry.extract(target) # ZIP001 (target via variable)
  end
end
Zip::File.open('uploads/archive.zip') do |zip|
  zip.each do |entry|
    entry.extract # ZIP001 (bare extract: dest defaults to entry name)
  end
end
Zip::File.open('uploads/archive.zip') do |zip|
  zip.each do |entry|
    entry.extract( # ZIP001 (multiline call)
      File.join('/tmp/out', entry.name))
  end
end

require 'nokogiri'

doc = Nokogiri::XML(File.read('users.xml'))
q = params[:q] # tainted
results = doc.xpath("//user[name='#{q}']") # XPATH001 (interpolated tainted var)
results = doc.xpath("//user[name='#{params[:q]}']") # XPATH001 (direct source interpolation)
results = doc.xpath(q) # XPATH001 (tainted var)
results = doc.xpath("//user[name='" + q + "']") # XPATH001 (concatenated)
results = doc.search("//user[name='#{q}']") # XPATH001 (search)
results = doc.at_xpath("//user[name='#{q}']") # XPATH001 (at_xpath)
results = doc.at("//user[name='#{q}']") # XPATH001 (at)
results = doc.xpath( # XPATH001 (multi-line call)
  "//user[name='#{q}']")

# Rails output escaping bypassed with raw() / html_safe (XSS007).
bio = params[:bio] # tainted
raw(params[:name]) # XSS007 (direct source) # XSS005
raw(bio) # XSS007 (tainted var) # XSS005
raw("Hello " + params[:name]) # XSS007 (concatenation) # XSS005
raw("Hello #{params[:name]}") # XSS007 (interpolation) # XSS005
params[:name].html_safe # XSS007 (direct source) # XSS005
bio.html_safe # XSS007 (tainted var) # XSS005
"Hello #{params[:name]}".html_safe # XSS007 (interpolation) # XSS005
# --- Issue #372: positive fixtures for rules that never fired on any fixture ---
# Rails output escaping bypassed (XSS007).
render html: user.bio.html_safe # XSS007 # XSS005
raw_bio = raw(user.bio) # XSS007 # XSS005

# --- Issue #296: UPL001 ported to Ruby ---
# Upload saved with no type check (UPL001).
def create
  uploaded = params[:file]
  File.binwrite("public/uploads/upload.bin", uploaded.read) # UPL001
end

# ActiveStorage attach with no type check (same rule; the scanner
# reports the first unvalidated upload in the file, covered above).
def update
  user.avatar.attach(params[:avatar])
end

# --- Issue #580: WEBrick bound to all interfaces (BIND001) ---
WEBrick::HTTPServer.new(:Host => '0.0.0.0') # BIND001

# SEC006: a provider token in a known leaked format
leaked_provider_token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
# SSTI001: user input rendered AS the template (ERB / render inline:).
tpl_src = params[:template] # tainted
tpl = ERB.new(tpl_src) # SSTI001 (tainted var)
output = tpl.result(binding)
ERB.new(params[:layout]).result # SSTI001 (direct source)
ERB.new("Hello " + params[:name]).result(binding) # SSTI001 (concat)
render inline: params[:body] # SSTI001 (direct source)
user_tpl = params[:tpl] # tainted
render(inline: user_tpl) # SSTI001 (tainted var, paren form)

# --- Issue #283: CORS002 ported to Ruby ---
# Reflected Origin: the request Origin is echoed back as the allowed origin (CORS002).
headers['Access-Control-Allow-Origin'] = request.headers['Origin'] # CORS002 (reflected Origin)
response.headers['Access-Control-Allow-Origin'] = request.headers["Origin"] # CORS002 (reflected Origin)

# rack-cors: credentials combined with a wildcard origin (CORS002).
Rails.application.config.middleware.insert_before 0, Rack::Cors do
  allow do
    origins '*'
    resource '*', headers: :any, methods: [:get, :post], credentials: true # CORS002 (credentials + wildcard)
  end
end

# --- Issue #309: Rails CSRF protection disabled (CSRF002) ---
# Skipping authenticity-token verification removes Rails' default
# forgery protection for the whole controller.
class SessionsController < ApplicationController
  skip_before_action :verify_authenticity_token # CSRF002

  def create
    render :new
  end
end

# skip_forgery_protection is the same opt-out by another name.
class PasswordsController < ApplicationController
  skip_forgery_protection # CSRF002

  def update
    render :edit
  end
end

# :null_session is only a hole in a controller that renders HTML
# forms — this one renders the form view.
class UsersController < ApplicationController
  protect_from_forgery with: :null_session # CSRF002

  def new
    render :new
  end
end

# --- Issue #854: HDR002 ported to Ruby ---
# Security headers set with weak values in a Rails controller: an
# HSTS max-age below one year, a CSP with 'unsafe-inline', and an
# X-Frame-Options value other than DENY / SAMEORIGIN.
class ApplicationController < ActionController::Base
  before_action :set_headers

  def set_headers
    response.headers["Strict-Transport-Security"] = "max-age=60" # HDR002 (short max-age)
    response.headers["Content-Security-Policy"] = "default-src 'self' 'unsafe-inline'" # HDR002 (unsafe-inline)
    headers["X-Frame-Options"] = "ALLOWALL" # HDR002 (not DENY / SAMEORIGIN)
  end
end

# Hardcoded cipher IVs (CRY004): a fixed string assigned to .iv is
# reused for every message.
cipher = OpenSSL::Cipher.new('aes-256-cbc')
cipher.iv = "0123456789abcdef" # CRY004
cipher.iv = '0123456789abcdef' # CRY004
cipher.iv = %q{0123456789abcdef} # CRY004
gcm_cipher = OpenSSL::Cipher.new('aes-256-gcm')
gcm_cipher.iv = "0123456789abcdef" # CRY004 (GCM nonce reuse)
# DBG001: Rails debug mode left on, plus debugger calls in shipped code.
config.consider_all_requests_local = true # DBG001
binding.pry # DBG001
byebug # DBG001
debugger # DBG001

# --- Issue #355: AUTH001 ported to Ruby ---
# A Rails admin controller with no authentication exposes its actions.
class Admin::UsersController < ApplicationController
  def index # AUTH001
    @users = User.all
    render json: @users
  end

  def show # AUTH001
    @user = User.find(params[:id])
    render json: @user
  end
end

# --- Issue #712: CRY007 BCrypt::Password.create with a low cost ---
weak_hash = BCrypt::Password.create(pw, cost: 4) # CRY007
medium_hash = BCrypt::Password.create(pw, cost: 8) # CRY007
rocket_hash = BCrypt::Password.create(pw, :cost => 4) # CRY007
# --- Issue #721: Ruby Kernel#open / bare open() with leading '|' pipe (CMD008) ---
open("|ls -la") # CMD008 (bare open with pipe)
open("|cat #{params[:file]}") # CMD008 (interpolated pipe)
Kernel.open("|whoami") # CMD008 (Kernel.open with pipe)
Kernel.open("|grep " + params[:q]) # CMD008 (concatenated pipe)
# Secrets compared with == leak timing info (CMP001).
if token == params[:token] # CMP001 (secret compared with ==)
  render json: { ok: true }
end
if api_key == request.headers['X-Api-Key'] # CMP001 (secret compared with ==)
  render json: { ok: true }
end

# --- Issue #719: SEC007 credential in URL query string (Ruby) ---
sec007_key = "<redacted>"
sec007_url = "https://api.example.com/data?api_key=#{sec007_key}"
Net::HTTP.get(URI(sec007_url)) # SEC007 (variable behind URI wrapper)
HTTParty.get("https://api.example.com/data?token=#{params[:token]}", timeout: 10) # SEC007 (interpolation)
RestClient.get("https://api.example.com/data?password=<redacted>") # SEC007 (literal shape)
Faraday.get("https://api.example.com/data?api_key=" + sec007_key) # SEC007 (concatenation)
URI.open("https://api.example.com/data?secret=<redacted>") # SEC007 (URI.open)
HTTParty.get "https://api.example.com/data?token=#{params[:token]}" # SEC007 (command-style, no parens)
RestClient.get(
  "https://api.example.com/data?password=<redacted>") # SEC007 (URL on next line)
@sec007_url = "https://api.example.com/data?token=#{params[:token]}"
Net::HTTP.get(URI(@sec007_url)) # SEC007 (instance-variable URL)

# Rails cookies set without HttpOnly / Secure (issue #209).
cookies[:session] = { value: token, httponly: false, secure: false } # COOKIE001 (both flags off)
cookies[:prefs] = params[:prefs] # COOKIE001 (no flags at all)
cookies[:remember] = { value: user.id, httponly: false } # COOKIE001 (HttpOnly off)
cookies.signed[:auth] = { value: token, secure: false } # COOKIE001 (Secure off)
cookies.encrypted[:secret] = { value: token } # COOKIE001 (no flags, encrypted)
cookies.permanent[:theme] = { value: theme } # COOKIE001 (no flags, permanent)

# Rails escaping bypass via raw() / html_safe on user input (XSS005 port).
xss005_bio = params[:bio] # tainted
raw(xss005_bio) # XSS005 (tainted var) # XSS007
raw(params[:name]) # XSS005 (direct source) # XSS007
params[:comment].html_safe # XSS005 (direct source) # XSS007
"<p>#{params[:name]}</p>".html_safe # XSS005 (interpolation) # XSS007
