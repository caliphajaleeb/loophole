# Fixture: vulnerable Python (intentionally insecure — scanner must flag)
import os
import subprocess
import hashlib
import random
import requests
from flask import Flask, request

app = Flask(__name__)

DB_PASSWORD = "s3cr3t-p@ssw0rd-2024"  # SEC002


def get_user(uid):
    q = f"SELECT * FROM users WHERE id = {uid}"  # SQLI002 via formatted var
    cursor.execute(q)


def get_order(oid):
    cursor.execute("SELECT * FROM orders WHERE id = %s" % oid)  # SQLI002 % format


@app.route('/run')
def run():
    cmd = request.args.get('cmd')  # tainted
    os.system("ping -c1 " + cmd)  # CMD002 critical (tainted)
    return "ok"


@app.route('/convert')
def convert():
    src = request.args.get('src')  # tainted
    subprocess.run("convert " + src + " out.png", shell=True)  # CMD002


@app.route('/fetch')
def fetch_url():
    url = request.args.get('url')  # tainted
    r = requests.get(url, verify=False)  # SSRF001 + TLS001
    return r.text


@app.route('/read')
def read():
    name = request.args.get('file')  # tainted
    return open('/data/' + name).read()  # PATH001 (tainted)


@app.route('/calc')
def calc():
    expr = request.args.get('expr')  # tainted
    return str(eval(expr))  # EVAL001 critical (tainted)


@app.route('/run')
def run():
    code = request.args.get('c')  # tainted
    exec(code)  # EVAL001 (issue #88)


@app.route('/compile')
def compile_code():
    code = request.args.get('code')  # tainted
    return compile(code, '<s>', 'eval')  # EVAL001 (issue #88)


def make_otp():
    return str(random.randint(100000, 999999))  # RAND002


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()  # CRY001 password hash


def hash_password_sha1(password):
    return hashlib.sha1(password.encode()).hexdigest()  # CRY002 password hash


def hash_password_sha256(password):
    return hashlib.sha256(password.encode()).hexdigest()  # CRY006 password hash


def hash_password_sha512(password):
    return hashlib.sha512(password.encode()).hexdigest()  # CRY006 password hash


@app.route('/admin/panel')
def admin_panel():  # vuln: no access control here
    return "secret admin stuff"


if __name__ == '__main__':
    app.run(debug=True)  # DBG001


# --- 2026 expansion: new-rule coverage ---
import pickle
import shelve
import yaml
import zipfile
import ssl
import re
import ldap
import xml.dom.minidom
import jwt
from flask import redirect
from pymongo import MongoClient

blob = pickle.loads(data)  # DESER001
cfg = yaml.load(text)  # DESER001 (no SafeLoader)
db = shelve.open(user_path)  # DESER001

zipfile.ZipFile(f).extractall('/tmp/out')  # ZIP001

users = MongoClient().db.users


@app.route('/find')
def find():
    return str(users.find_one({"user": request.args.get('u')}))  # NOSQL001


@app.route('/upload', methods=['POST'])
def upload():
    f = request.files['doc']  # UPL001
    f.save('/uploads/' + f.filename)
    return "saved"


@app.route('/go')
def go():
    return redirect(request.args.get('next'))  # REDIR001


payload = jwt.decode(tok, "secret", algorithms=["none"])  # JWT002

ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # TLS002

cipher = AES.new(key, AES.MODE_ECB)  # CRY005

iv = b'0123456789abcdef'  # CRY004
cipher = DES.new(key, DES.MODE_CBC, iv)  # CRY003


def log_attempt(token):
    app.logger.info("login token: " + token)  # LOG001


def log_user_input(request):
    username = request.form["username"]  # tainted
    app.logger.info("Login attempt for user: " + username)  # LOG002
    app.logger.info(f"Login attempt for user: {username}")  # LOG002


def ldap_lookup(user):
    return conn.search_s('dc=example,dc=com', ldap.SCOPE_SUBTREE, "(uid=" + user + ")")  # LDAP001


EMAIL_RE = re.compile(r"(a+)+$")  # REDOS001


# --- Issue #160: REDOS002 ported to Python (re.* built from user input) ---
def search_users(request):
    pattern = request.args.get("pattern")  # tainted
    rx = re.compile(pattern)  # REDOS002 (tainted)
    return [u for u in ["alice", "bob"] if rx.search(u)]


def find_text(request):
    # re.search() takes the same shape (verified against the issue repro);
    # spelled re.match() here because this file is LDAP-gated and
    # LDAP001's generic .search() sink would also fire on re.search().
    user_pat = request.form["pat"]  # tainted
    m = re.match(user_pat, "some text here")  # REDOS002 (tainted)
    return m


def find_text_concat(request):
    q = request.args.get("q")  # tainted
    rx = re.compile("^" + q + "$")  # REDOS002 (concatenated)
    rx2 = re.compile(f"^{q}$")  # REDOS002 (interpolated)
    return rx, rx2


doc = xml.dom.minidom.parseString(xml_data)  # XXE001


# --- Issue #6: Django / FastAPI taint sources ---
# Django: request.GET flows into a SQL query (taint-annotated finding).
def django_get_user(request):
    duser_id = request.GET["id"]  # tainted (Django)
    cursor.execute("SELECT * FROM users WHERE id = %s" % duser_id)  # SQLI002 (tainted)


# Django: request.GET used directly in the sink call (1-hop taint).
def django_get_user_direct(request):
    cursor.execute("SELECT * FROM users WHERE id IN (%s)" % request.GET["id"])  # SQLI002 (tainted)


# Django: request.POST flows into a shell command.
def django_run(request):
    dcmd = request.POST["cmd"]  # tainted (Django)
    os.system("ping -c1 " + dcmd)  # CMD002 critical (tainted)


# FastAPI: request.query_params flows into a shell command.
async def fastapi_run(request):
    fname = request.query_params["name"]  # tainted (FastAPI)
    os.system("echo " + fname)  # CMD002 critical (tainted)


# FastAPI: await request.json() flows into a SQL query.
async def fastapi_search(request):
    body = await request.json()  # tainted (FastAPI)
    cursor.execute("SELECT * FROM items WHERE sku = %s" % body["sku"])  # SQLI002 (tainted)


# --- Issue #96: cross-language secret fixtures ---
API_KEY = "sk-live-9f2k4m7q8w3e5r6t7y2u9i4o6p1"  # SEC001

# --- Issue #97: ERR001 exception details leaked to the client ---
import traceback


@app.route('/error')
def show_error():
    try:
        risky()
    except Exception:
        return traceback.format_exc()  # ERR001


# --- Issue #85: XSS006 — Python template escaping bypasses ---
from django.utils.safestring import mark_safe
from markupsafe import Markup
from jinja2 import Environment
from flask import render_template_string


def hello(request):
    return mark_safe(request.GET['q'])  # XSS006 (tainted)


def welcome(request):
    name = request.GET['name']  # tainted (Django)
    return Markup(f"<b>{name}</b>")  # XSS006 (interpolated)


@app.route('/shout')
def shout():
    q = request.args.get('q')  # tainted
    return mark_safe("<b>" + q + "</b>")  # XSS006 (concatenated)


@app.route('/greet')
def greet():
    name = request.args.get('name')  # tainted
    html = "<b>" + name + "</b>"
    return mark_safe(html)  # XSS006 (non-literal variable)


@app.route('/tpl')
def tpl():
    name = request.args.get('name')  # tainted
    return render_template_string("Hello {{ name|safe }}", name=name)  # XSS006 (|safe)


env = Environment(autoescape=False)  # XSS006 (autoescape off)


# --- Issue #89: Django .raw()/.extra() and SQLAlchemy text() SQLi ---
from sqlalchemy import text


def django_raw_vuln(request):
    name = request.GET["name"]  # tainted (Django)
    users = User.objects.raw("SELECT * FROM users WHERE name = '%s'" % name)  # SQLI002 % format
    return users


def django_extra_vuln(request):
    name = request.GET["name"]  # tainted (Django)
    users = User.objects.extra(where=["name = '%s'" % name])  # SQLI002 % format
    return users


def sqlalchemy_text_vuln(request):
    name = request.GET["name"]  # tainted (Django)
    q = text(f"SELECT * FROM users WHERE name = '{name}'")  # SQLI002 f-string
    return q


# --- Issue #261: variable-mediated SQLI002 ---
def get_user_by_name(username):
    query = "SELECT * FROM users WHERE username = '%s'" % username
    cursor.execute(query)  # SQLI002 via % formatted var


# --- Issue #161: XPath injection (XPATH001) ---
from lxml import etree


def xpath_vuln(request):
    username = request.args.get("user")  # tainted
    tree = etree.parse("users.xml", etree.XMLParser(resolve_entities=False))
    result = tree.xpath("//user[name='" + username + "']/email")  # XPATH001 NOSONAR
    return result


# --- Issue #366: EVAL006 — Python dynamic import of user-controlled module ---
import importlib


@app.route('/load')
def load_plugin(request):
    name = request.args.get("mod")  # tainted
    mod = importlib.import_module(name)  # EVAL006 (tainted)
    cls = __import__(name)  # EVAL006 (tainted)
    return mod, cls

# --- Issue #372: positive fixtures for rules that never fired on any fixture ---
import paramiko

ssh = paramiko.SSHClient()
ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())  # SSH001


def check_login(user):
    assert user.is_authenticated  # ASSERT001

# --- Issue #497: CLEAR001 cleartext FTP (was Ruby-only) ---
import ftplib

ftp = ftplib.FTP('ftp.example.com')  # CLEAR001

# --- Issue #484: CRY007 weak bcrypt/argon2 cost factor ---
import bcrypt
import argon2

h = bcrypt.hashpw(b"hunter2", bcrypt.gensalt(rounds=4))  # CRY007
ph = argon2.PasswordHasher(time_cost=1)  # CRY007

# --- Issue #498: EXC001 swallowed exceptions (Python) ---


def swallow_errors():
    # EXC001: exception swallowed (except: pass)
    try:
        risky()
    except Exception:
        pass

    # EXC001: exception swallowed (named, except: pass)
    try:
        risky()
    except Exception as exc:
        pass

    # EXC001: exception swallowed (bare except: pass)
    try:
        risky()
    except:
        pass

# SEC006: a provider token in a known leaked format
leaked_provider_token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

# --- Issue #571: SEC007 credential in URL query string ---
import requests

api_key = "sk-live-9f2c4a7d1e5b8a3c6d0f2a4b6"
url = "https://api.example.com/data?api_key=" + api_key
requests.get(url, timeout=10)  # SEC007 (variable: sensitive param in query string)

token = request.args.get("token")  # tainted
requests.get("https://api.example.com/data?token=" + token, timeout=10)  # SEC007 (taint shape)
requests.get("https://api.example.com/data?password=hunter2", timeout=10)  # SEC007 (literal shape)
# --- Issue #364: MASS001 ported to Python (model built from raw request data) ---
def create_user(request):
    user = User(**request.form.to_dict())  # MASS001
    return user


def update_profile(request):
    profile.update(request.json)  # MASS001
    return profile


def create_account(request):
    account = Account.objects.create(**request.POST)  # MASS001
    return account


def create_member(request):
    data = request.data  # tainted
    member = Member(**data)  # MASS001 (tainted var)
    return member

# --- Issue #222: taint flows through derived expressions ---
user_input = input()
built_path = "/data/" + user_input
open(built_path)  # PATH001
stripped_path = user_input.strip()
open(stripped_path)  # PATH001
built_url = "https://api.example.com/" + user_input
requests.get(built_url, timeout=10)  # SSRF001
acc_path = "/data/"
acc_path += user_input
open(acc_path)  # PATH001
chosen_path = user_input if True else "safe"
open(chosen_path)  # PATH001
holder = {"k": user_input}
open(holder["k"])  # PATH001
user_items = [user_input]
open(user_items[0])  # PATH001
fbuilt_path = f"/data/{user_input}"
open(fbuilt_path)  # PATH001
req_args = request.args
aliased = req_args.get("x")
open(aliased)  # PATH001


# --- Issue #723: LIB001 — native library loaded from a user-controlled path ---
import ctypes

ctypes.CDLL(request.args.get("lib"))  # LIB001
user_lib = request.form["lib"]  # tainted
ctypes.cdll.LoadLibrary(user_lib)  # LIB001

# --- Issue #359: DISP001 ported to Python ---
disp_method = request.args.get("method")
result = getattr(obj, disp_method)()  # DISP001
setattr(obj, request.args.get("attr"), value)  # DISP001
disp_name = getattr(user, "display_name")
disp_handler = getattr(handler, "list_items")
getattr(obj, "del_" + request.args.get("suffix"))  # DISP001
getattr(obj, f"run_{request.args.get('op')}")  # DISP001
