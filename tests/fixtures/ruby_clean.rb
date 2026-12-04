# Fixture: clean Ruby — the scanner must report ZERO findings here.
require 'open3'
require 'securerandom'
require 'json'
require 'open-uri'
require 'net/http'

name = params[:name] || 'guest'
User.where("name = ?", name)
User.where(name: name)
User.find_by_sql(["SELECT * FROM users WHERE id = ?", params[:id]])

cmd = params[:cmd] || ''
allowed = %w[resize rotate]
if allowed.include?(cmd)
  puts "action: #{cmd}"
end

system("ls", "-la")
system("ls", cmd)
Open3.capture3("ls", "-la")
`ls -la`
%x[ls -la]

q = %q{SELECT * FROM users WHERE id = #{current_user.id}}
User.where(q) # safe: %q does not interpolate
q2 = %Q{SELECT * FROM users WHERE id = 1}
User.where(q2) # safe: %Q without interpolation is constant

eval("1 + 1")

data = JSON.parse(params[:payload])
doc = YAML.safe_load(params[:yaml])
oj_literal = Oj.load('{"a":1}') # safe: constant JSON string
oj_strict = Oj.load(data, mode: :strict) # safe: strict mode never revives objects
oj_compat = Oj.load(data, mode: :compat) # safe: compat mode never revives objects
oj_strict_load = Oj.strict_load(data) # safe: strict_load never revives objects

safe_token = SecureRandom.hex(32)
Digest::SHA256.hexdigest("static-pepper") # safe: SHA-256 of a static string, not a password
Digest::MD5.hexdigest(File.read('logo.png')) # safe: checksum of non-secret data
otp = SecureRandom.random_number(1_000_000)

# verified JWT with a real key and a pinned algorithm is safe
claims = JWT.decode(token, key, true, algorithm: 'HS256')
example = "JWT.decode(token, nil, false, algorithm: 'none')"
# JWT.decode(token, nil, false, algorithm: 'none')

# a dice roll for the game
dice = rand(1..6)

# system(cmd) is dangerous — a comment naming a sink must stay silent
# params[:id] is validated upstream — a comment naming a source must not taint

user_params = params.require(:user).permit(:name, :email)
@user = User.new(user_params) # safe: Strong Parameters
@account.update(params[:account].permit(:name)) # safe: inline permit
User.new(name: params[:name]) # safe: explicit keys

method = params[:method] || 'show'
allowed_methods = %w[show index]
if allowed_methods.include?(method)
  obj.send(method) # safe: method name validated against an allowlist
end
obj.send(method) if allowed_methods.include?(method) # safe: trailing guard
obj.send(:show) # safe: literal symbol
user.public_send("show") # safe: literal string
klass_name = params[:klass]
raise 'bad class' unless %w[User Post].include?(klass_name)
klass_name.constantize # safe: class name validated against an allowlist
'User'.constantize # safe: literal class name
URI.open("https://example.com/feed.xml").read # safe: fixed URL
feed = Net::HTTP.get(URI("https://example.com/api")) # safe: fixed URL
HTTParty.get("https://example.com/status") # safe: fixed URL
RestClient.get("https://example.com/status") # safe: fixed URL
Faraday.get("https://example.com/health") # safe: fixed URL
open("https://example.com/feed.xml") # safe: fixed URL (open-uri)
URI.open('https://example.com/#{feed}') # safe: single quotes, no interpolation

# fixed literal paths stay silent (PATH001)
File.read("/etc/hostname")
File.open("config/settings.yml", "r").read
IO.read("data/seed.txt")
send_file "public/report.pdf"
File.foreach("data/rows.csv") { |l| puts l }
File.write("tmp/out.txt", params[:data]) # safe: tainted content, fixed path
File.read('uploads/#{name}') # safe: single quotes, no interpolation
File.read("static/" + "name.txt") # safe: concat of literals
# File.read(params[:x]) in a comment must stay silent
example = "File.read(params[:x])" # safe: sink named inside a string
File.readable?(params[:x]) # safe: predicate, not a file read
File.readlines(params[:x]) # safe: different method, not in the sink list

# Net::HTTP.get(params[:url]) in a comment must stay silent

# Literal header values are safe, and a sink named only in a comment
# must stay silent.
headers['X-Frame-Options'] = 'DENY'
response.headers['Content-Type'] = 'text/html; charset=utf-8'
headers['X-Tag'] = 'user #1' # safe: literal with a hash, no interpolation
# headers['X-Custom'] = params[:x] is an insecure example.
clean_val = "fixed"
headers['X-Clean'] = "prefix" + clean_val # safe: concatenation of literals and a clean var
headers['X-Const'] = %w[inline attachment].include?(params[:mode]) ? 'inline' : 'attachment' # safe: validated pick of literals
headers['X-Pct'] = %(nosniff) # safe: percent literal
headers['X-Word'] = "Hello #{ 'params' }" # safe: literal word inside interpolation
fake_sink = "headers['X-Fake'] = params[:x]" # safe: sink inside a string

# encrypted equivalents of FTP/Telnet stay clean (CLEAR001)
require 'net/sftp'
Net::SFTP.start('example.com', 'deploy') do |sftp|
  sftp.download!('/remote/file', '/local/file')
end
require 'net/ssh'
ssh = Net::SSH.start('example.com', 'deploy')
ssh.close

# Preserve certificate verification on Net::HTTP and SSLContext clients.
http.verify_mode = OpenSSL::SSL::VERIFY_PEER
OpenSSL::SSL::SSLContext.new.tap { |c| c.verify_mode = OpenSSL::SSL::VERIFY_PEER }
# http.verify_mode = OpenSSL::SSL::VERIFY_NONE is an insecure example.
example = 'http.verify_mode = OpenSSL::SSL::VERIFY_NONE'

# HTTP clients that keep verification on stay clean (TLS003).
resp = HTTParty.get("https://api.example.com/v1/ping")
http = Net::HTTP.new(uri.host, uri.port)
http.use_ssl = true
resp = HTTParty.get(url, verify: true)
body = URI.open(url, ssl_verify_mode: OpenSSL::SSL::VERIFY_PEER).read

# Pinning TLS 1.2+ stays clean (TLS002).
ctx = OpenSSL::SSL::SSLContext.new
ctx.ssl_version = :TLSv1_2
ctx.ssl_version = :TLSv1_3
ctx.ssl_version = "TLSv1_2"
# Rendering a generic message stays clean, and logging the error
# server-side only stays clean (ERR001).
render json: { error: 'Something went wrong' }, status: 500
render plain: 'An error occurred'
Rails.logger.error(e.message)
Rails.logger.error(e.full_message)
# A commented-out render stays clean, and so does a quoted example.
# render json: e.message
example = 'render json: e.message'
render plain: 'Error'; Rails.logger.error(e.message)
# LDAP filters built with the library or fully static strings stay clean.
require 'net/ldap'
ldap = Net::LDAP.new(host: 'ldap.example.com')
ldap.search(base: 'dc=example,dc=com', filter: '(uid=alice)') # safe: static filter
ldap.search(filter: Net::LDAP::Filter.eq('cn', params[:name])) # safe: library escaping
ldap.search(filter: Net::LDAP::Filter.eq('uid', 'bob')) # safe: static library filter

# Secrets read from the environment stay clean (SEC001–SEC005).
api_key = ENV.fetch('API_KEY', nil)
password = ENV.fetch('DB_PASSWORD', nil)
config = { api_key: ENV.fetch('API_KEY', nil) }
# Placeholder values stay silent (SEC001/SEC002/SEC005).
api_key = "your-api-key-here"
password = ENV.fetch('DB_PASSWORD', nil)
token = "example-token-1234567890"

# A long ENV.fetch name is not a secret (SEC005 false positive, PR #350 review).
secret_key = ENV.fetch("XK9fQ2mV7pL4tR8wB3nF6yH1cJ5dG0sA")
# Regexes without nested quantifiers stay clean (REDOS001).
PHONE_RE = /\A\d{3}-\d{4}\z/
WORD_RE = %r{\A\w+\z}
input.match?(/\A[a-z]+\z/) # safe: no repeated group at all

# Logging ordinary values stays clean (LOG001).
Rails.logger.info("user #{user.id} signed in") # safe: user id only
masked = "****" + token[-4..]
Rails.logger.info("token=#{masked}") # safe: redacted value
logger.debug("user #{current_user.email} logged in") # safe: identity only
puts "action: #{action}" # safe: plain action name
# Zip extraction guarded by a destination-containment check (ZIP001).
# Zip extraction guarded by a destination-containment check (ZIP001).
require 'zip'
dest = '/tmp/unpacked'
Zip::File.open('uploads/archive.zip') do |zip|
  zip.each do |entry|
    target = File.expand_path(File.join(dest, entry.name))
    next unless target.start_with?(File.expand_path(dest) + File::SEPARATOR)
    entry.extract(target)
  end
end
# A fixed destination and read-only entry access stay clean (ZIP001).
Zip::File.open('uploads/archive.zip') do |zip|
  zip.each do |entry|
    entry.extract('/tmp/fixed.txt')
    content = entry.get_input_stream.read
    puts content
  end
end
# A commented-out extract and a quoted example stay clean (ZIP001).
# entry.extract(File.join(dest, entry.name))
example = "entry.extract(File.join(dest, entry.name))"

require 'nokogiri'

doc = Nokogiri::XML(File.read('users.xml'))
results = doc.xpath("//user[@role='admin']") # XPATH001-safe (literal)
results = doc.search("//user[@role='admin']") # XPATH001-safe (literal)
results = doc.at_xpath("//user[@role='admin']") # XPATH001-safe (literal)
results = doc.at("//user[@role='admin']") # XPATH001-safe (literal)
results = doc.xpath('//user[name=\'#{q}\']') # XPATH001-safe: single quotes do not interpolate

# Static literals and escape()-wrapped values marked safe stay clean (XSS007).
raw("<b>hi</b>")
"<b>hi</b>".html_safe
raw("Hello " + "world")
raw(escape(params[:name]))
escape(params[:name]).html_safe
raw(%q{<b>hi</b>})
# raw(params[:x]) in a comment must stay silent
xss_example = "raw(params[:x])"

# SSTI001: fixed templates stay clean — only the data varies.
ERB.new("Hello #{params[:name]}").result # safe: literal template, data only
ERB.new("<p>Welcome</p>").result(binding) # safe: literal template
render inline: "<b>Hello</b>" # safe: literal template
render :show # safe: fixed template name
render "users/index" # safe: fixed template name
example = 'render inline: params[:body]' # safe: quoted example
