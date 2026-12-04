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

# Live credentials written to logs (LOG001).
Rails.logger.info("login #{params[:password]}") # LOG001 (interpolated source)
Rails.logger.debug("token=#{token}") # LOG001 (interpolated variable)
logger.warn(password) # LOG001 (bare variable)
Rails.logger.warn(params[:password]) # LOG001 (direct source)
logger.error("auth #@token") # LOG001 (shorthand interpolation)
STDOUT.puts("secret=#{secret}") # LOG001 (STDOUT)
puts "api_key=#{api_key}" # LOG001 (puts)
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
raw(params[:name]) # XSS007 (direct source)
raw(bio) # XSS007 (tainted var)
raw("Hello " + params[:name]) # XSS007 (concatenation)
raw("Hello #{params[:name]}") # XSS007 (interpolation)
params[:name].html_safe # XSS007 (direct source)
bio.html_safe # XSS007 (tainted var)
"Hello #{params[:name]}".html_safe # XSS007 (interpolation)
# --- Issue #372: positive fixtures for rules that never fired on any fixture ---
# Rails output escaping bypassed (XSS007).
render html: user.bio.html_safe # XSS007
raw_bio = raw(user.bio) # XSS007

# SSTI001: user input rendered AS the template (ERB / render inline:).
tpl_src = params[:template] # tainted
tpl = ERB.new(tpl_src) # SSTI001 (tainted var)
output = tpl.result(binding)
ERB.new(params[:layout]).result # SSTI001 (direct source)
ERB.new("Hello " + params[:name]).result(binding) # SSTI001 (concat)
render inline: params[:body] # SSTI001 (direct source)
user_tpl = params[:tpl] # tainted
render(inline: user_tpl) # SSTI001 (tainted var, paren form)
