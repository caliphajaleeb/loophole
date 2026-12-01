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

token = rand(1_000_000) # RAND005 (weak randomness for token)
otp = rand(100000..999999) # RAND005 (OTP)
safe_token = SecureRandom.hex(32) # safe: SecureRandom

Digest::MD5.hexdigest(password) # CRY001 (MD5 password hash)
Digest::SHA1.hexdigest(password) # CRY002 (SHA-1 password hash)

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

require 'net/ftp'
ftp = Net::FTP.new('ftp.example.com') # CLEAR001
ftp.getbinaryfile('report.csv', '/tmp/report.csv')
require 'net/telnet'
tn = Net::Telnet.new('Host' => 'example.com', 'Port' => 23) # CLEAR001

# TLS verification disabled on Net::HTTP and SSLContext clients.
http.verify_mode = OpenSSL::SSL::VERIFY_NONE # TLS001
OpenSSL::SSL::SSLContext.new.tap { |c| c.verify_mode = OpenSSL::SSL::VERIFY_NONE } # TLS001
jwt_claims = JWT.decode(token, nil, false) # JWT002 (signature verification disabled)
jwt_none = JWT.decode(token, nil, true, algorithm: 'none') # JWT002 ('none' algorithm)
JWT.decode(token.to_s.strip, key, false)
JWT.decode(token, key, true,
  algorithms: %w[HS256 none])
JWT.encode(payload, nil, 'none')

# PATH001: Ruby file sinks with a user-influenced path.
fname = params[:file] # tainted
data = File.read(fname) # PATH001 (tainted var)
content = File.open(params[:path], 'r').read # PATH001 (direct source)
IO.read(params[:doc]) # PATH001
send_file params[:download] # PATH001 (paren-less)
send_file(params[:report]) # PATH001
File.write(params[:out], data) # PATH001 (tainted path)
File.foreach(params[:list]) { |line| puts line } # PATH001
File.read("uploads/#{params[:name]}") # PATH001 (interpolation)
upath = "data/#{params[:id]}.txt" # formatted
File.read(upath) # PATH001 (formatted var)
