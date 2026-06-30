#!/usr/bin/env python3
"""
Directory Leak Pro v8.0 - Ultimate Final Edition
Dev: Bima Balance | Team: Ikan Julung Julung
Fitur: Auth bypass (basic/digest), S3 bucket detection, Proxy support, Adaptive rate limit, HTML report.
"""
import subprocess
import requests
import threading
import time
import re
import json
import random
import sys
import os
import socket
import hashlib
import base64
from urllib.parse import urlparse, parse_qs, urlencode, quote, unquote, urljoin
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import defaultdict, deque
from requests.adapters import HTTPAdapter
from requests.packages.urllib3.exceptions import InsecureRequestWarning
try:
    from tqdm import tqdm
    HAS_TQDM = True
except:
    HAS_TQDM = False
import urllib3
urllib3.disable_warnings(InsecureRequestWarning)

# ========== KONFIG ==========
THREADS = 40
TIMEOUT = 12
MAX_RETRY = 3
VERBOSE = True
MAX_RECURSIVE = 2
REPORT_HTML = "dir_leak_report.html"
REPORT_JSON = "dir_leak_report.json"
REPORT_CSV = "dir_leak_report.csv"
REPORT_TXT = "dir_leak_report.txt"
LOG_FILE = "dir_leak_debug.log"
PROXY = None  # isi dengan "http://127.0.0.1:8080" kalo pake Burp
HEADERS_BASE = {
    "Accept": "*/*",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate, br",
    "Connection": "keep-alive",
    "Cache-Control": "no-cache"
}
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 15_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Windows NT 10.0; rv:109.0) Gecko/20100101 Firefox/115.0"
]
WORDLIST_SOURCES = [
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt",
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/directory-list-2.3-small.txt",
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-small-directories.txt",
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-large-directories.txt",
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/big.txt"
]
PARAM_SOURCES = [
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/burp-parameter-names.txt",
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common-parameters.txt",
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-large-words.txt"
]
DEFAULT_CREDENTIALS = [
    ("admin", "admin"),
    ("admin", "password"),
    ("root", "root"),
    ("root", ""),
    ("user", "user"),
    ("user", "password"),
    ("guest", "guest"),
    ("administrator", "administrator"),
    ("administrator", "password"),
    ("admin", "12345"),
    ("admin", "123456"),
    ("root", "123456"),
    ("root", "password"),
    ("user", "123456"),
    ("guest", "password"),
    ("test", "test"),
]
# ==================================

def log(msg, level="INFO"):
    if VERBOSE:
        print(f"[{time.strftime('%H:%M:%S')}] [{level}] {msg}")
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"[{time.ctime()}] [{level}] {msg}\n")

class AdaptiveRateLimiter:
    def __init__(self, initial_delay=0.05, max_delay=3.0):
        self.delay = initial_delay
        self.max_delay = max_delay
        self.success_count = 0
        self.failure_count = 0
        self.lock = threading.Lock()
    def update(self, success):
        with self.lock:
            if success:
                self.success_count += 1
                if self.success_count > 15 and self.delay > 0.02:
                    self.delay = max(0.02, self.delay - 0.01)
                    self.success_count = 0
            else:
                self.failure_count += 1
                if self.failure_count > 3:
                    self.delay = min(self.max_delay, self.delay * 1.5)
                    self.failure_count = 0
    def wait(self):
        time.sleep(self.delay + random.uniform(-0.01, 0.03))

class CircuitBreaker:
    def __init__(self, failure_threshold=3, reset_timeout=20):
        self.failure_threshold = failure_threshold
        self.reset_timeout = reset_timeout
        self.failures = defaultdict(int)
        self.last_failure = defaultdict(float)
    def allow(self, key):
        if key in self.failures and self.failures[key] >= self.failure_threshold:
            if time.time() - self.last_failure[key] > self.reset_timeout:
                self.failures[key] = 0
                return True
            return False
        return True
    def record_failure(self, key):
        self.failures[key] += 1
        self.last_failure[key] = time.time()
    def record_success(self, key):
        self.failures[key] = max(0, self.failures[key] - 1)

def get_session(cb, rate_limiter):
    s = requests.Session()
    s.verify = False
    if PROXY:
        s.proxies = {"http": PROXY, "https": PROXY}
    adapter = HTTPAdapter(pool_connections=50, pool_maxsize=50)
    s.mount('http://', adapter)
    s.mount('https://', adapter)
    orig = s.request
    def req(method, url, **kwargs):
        key = urlparse(url).netloc
        if not cb.allow(key):
            raise Exception(f"Circuit open {key}")
        for attempt in range(MAX_RETRY+1):
            try:
                rate_limiter.wait()
                resp = orig(method, url, timeout=TIMEOUT, **kwargs)
                if resp.status_code in [429, 503] and attempt < MAX_RETRY:
                    cb.record_failure(key)
                    wait = (2 ** attempt) + random.uniform(0, 1)
                    log(f"Rate limited {key}, waiting {wait:.2f}s", "WARN")
                    time.sleep(wait)
                    rate_limiter.update(False)
                    continue
                if resp.status_code in [403, 500, 502, 504] and attempt < MAX_RETRY:
                    cb.record_failure(key)
                    time.sleep(0.5 * (2 ** attempt))
                    continue
                cb.record_success(key)
                rate_limiter.update(True)
                return resp
            except (requests.exceptions.ConnectionError, requests.exceptions.Timeout, requests.exceptions.SSLError) as e:
                if attempt < MAX_RETRY:
                    cb.record_failure(key)
                    time.sleep(0.5 * (2 ** attempt))
                    continue
                else:
                    raise
            except Exception as e:
                raise
        raise requests.exceptions.RetryError("Max retries")
    s.request = req
    return s

def fetch_wordlist():
    all_paths = set()
    for src in WORDLIST_SOURCES:
        try:
            resp = requests.get(src, timeout=20, proxies={"http": PROXY, "https": PROXY} if PROXY else None)
            if resp.status_code == 200:
                lines = resp.text.splitlines()
                for line in lines:
                    line = line.strip()
                    if not line or line.startswith('#') or line.startswith('//'):
                        continue
                    if len(line) < 200:
                        all_paths.add(line)
                log(f"ambil {len(lines)} baris dari {src}, total path terkumpul: {len(all_paths)}")
        except Exception as e:
            log(f"gagal fetch {src}: {e}", "WARN")
    # backup extensions
    if all_paths:
        exts = ['.bak','.old','.swp','.tmp','.backup','.orig','.save','.~','.git','.svn','.env','.config','.json','.xml','.yaml','.yml','.ini','.conf','.htaccess','.htpasswd']
        new_paths = set()
        for p in list(all_paths)[:500]:
            for ext in exts:
                new_paths.add(p + ext)
        all_paths.update(new_paths)
    if not all_paths:
        all_paths = {"admin","backup","images","uploads","css","js","assets","tmp","logs","config"}
    log(f"TOTAL PATH AKHIR: {len(all_paths)}")
    return list(all_paths)

def fetch_parameters():
    params = set()
    for src in PARAM_SOURCES:
        try:
            resp = requests.get(src, timeout=15, proxies={"http": PROXY, "https": PROXY} if PROXY else None)
            if resp.status_code == 200:
                for line in resp.text.splitlines():
                    p = line.strip()
                    if p and not p.startswith('#') and not p.startswith('//') and len(p) < 100:
                        params.add(p)
                log(f"ambil {len(params)} parameter dari {src}")
        except Exception as e:
            log(f"gagal fetch {src}: {e}", "WARN")
    if not params:
        params = {"id","page","view","q","s","search","query","keyword","input"}
    log(f"total parameter: {len(params)}")
    return list(params)

def get_subdomains(domain):
    log(f"subfinder scanning {domain}...")
    try:
        proc = subprocess.run(["subfinder", "-d", domain, "-silent"], capture_output=True, text=True, timeout=60, check=False)
        if proc.returncode == 0:
            subs = [s.strip() for s in proc.stdout.splitlines() if s.strip()]
            log(f"ditemukan {len(subs)} subdomain")
            return subs
    except:
        pass
    return [domain]

def test_auth_bypass(url):
    """Test basic/digest auth bypass with default credentials."""
    for username, password in DEFAULT_CREDENTIALS:
        auth = base64.b64encode(f"{username}:{password}".encode()).decode()
        headers = HEADERS_BASE.copy()
        headers["Authorization"] = f"Basic {auth}"
        try:
            resp = requests.get(url, headers=headers, timeout=5, verify=False, proxies={"http": PROXY, "https": PROXY} if PROXY else None)
            if resp.status_code == 200 and not re.search(r'401|unauthorized|login', resp.text, re.I):
                return True, username, password
        except:
            continue
    return False, None, None

def stream_crawl_and_test(subdomain, session, paths, param_list, results, lock, progress):
    """Crawl + test realtime per subdomain."""
    base = f"https://{subdomain}"
    queue = deque(paths[:5000])
    visited = set()
    depth = 0
    tested = 0
    
    # test S3 bucket
    s3_url = f"https://{subdomain}.s3.amazonaws.com"
    test_s3_bucket(s3_url, session, results, lock, progress)
    
    while queue and depth <= MAX_RECURSIVE and tested < 2000:
        path = queue.popleft()
        key = f"{base}:{path}"
        if key in visited:
            continue
        visited.add(key)
        tested += 1
        
        # test path langsung
        result, subpath = test_path_fast(base, path, session, depth)
        if result:
            with lock:
                results.append(result)
                log(f"!! DIRECTORY LISTING: {result['url']} (path={path})", "VULN")
                if progress: progress.update(1)
            if subpath and depth < MAX_RECURSIVE:
                queue.append(subpath)
        
        # test auth bypass
        auth_success, user, pwd = test_auth_bypass(f"{base}/{path}/")
        if auth_success:
            with lock:
                results.append({"url": f"{base}/{path}/", "path": path, "depth": depth, "base": base, "auth": f"{user}:{pwd}"})
                log(f"!! AUTH BYPASS: {base}/{path}/ (creds={user}:{pwd})", "VULN")
                if progress: progress.update(1)
        
        if tested % 20 == 0:
            if progress: progress.update(1)
        time.sleep(random.uniform(0.02, 0.08))
    if progress: progress.update(1)

def test_s3_bucket(url, session, results, lock, progress):
    """Test jika subdomain adalah S3 bucket yang terbuka."""
    try:
        resp = session.request("GET", url, timeout=10)
        if resp.status_code == 200:
            # cek apakah ini listing S3
            if 'ListBucketResult' in resp.text or '<Contents>' in resp.text:
                with lock:
                    results.append({"url": url, "path": "", "depth": 0, "base": url, "type": "s3"})
                    log(f"!! S3 BUCKET LISTING: {url}", "VULN")
                    if progress: progress.update(1)
                return True
    except:
        pass
    return False

def test_path_fast(base, path, session, depth):
    """Test satu path cepat."""
    if path.startswith('/'):
        path = path[1:]
    
    test_urls = []
    for p in ['', '?restype=dir', '?dir=1', '?show=all', '?index=1']:
        test_urls.append(f"{base}/{path}/{p}")
        test_urls.append(f"{base}/{path}?{p}")
    
    headers = HEADERS_BASE.copy()
    headers["User-Agent"] = random.choice(USER_AGENTS)
    headers["X-Forwarded-For"] = f"{random.randint(1,255)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}"
    headers["X-Real-IP"] = headers["X-Forwarded-For"]
    
    for test_url in test_urls:
        try:
            resp = session.request("GET", test_url, headers=headers)
            if resp.status_code == 200:
                content_type = resp.headers.get('Content-Type', '')
                if is_directory_listing(resp.text, content_type):
                    # verifikasi
                    verified = False
                    if 'html' in content_type:
                        links = re.findall(r'<a href="([^"]+)"', resp.text)
                        for link in links[:2]:
                            if link and not link.startswith('?') and not link.startswith('/') and not link.startswith('http'):
                                f_url = urljoin(test_url, link)
                                try:
                                    fresp = session.request("GET", f_url, headers=headers)
                                    if fresp.status_code == 200:
                                        verified = True
                                        break
                                except:
                                    pass
                    if not verified and 'json' in content_type:
                        try:
                            data = json.loads(resp.text)
                            if isinstance(data, (list, dict)) and len(data) > 0:
                                verified = True
                        except:
                            pass
                    if not verified and re.search(r'parent directory|\.\./', resp.text, re.I):
                        verified = True
                    if verified:
                        subpath = None
                        if depth < MAX_RECURSIVE:
                            sub_links = re.findall(r'<a href="([^"]+)"', resp.text)
                            for sl in sub_links:
                                if sl and not sl.startswith('?') and not sl.startswith('http') and not sl.startswith('/'):
                                    sp = sl.strip('/')
                                    if sp and not re.search(r'\.(html|php|asp|jsp|py|pl|cgi|do|action|js|css|png|jpg|gif|ico|pdf|txt|xml|json|zip|tar|gz|rar|7z|sql|db|log)$', sp, re.I):
                                        subpath = sp
                                        break
                        return {"url": test_url, "path": path, "depth": depth, "base": base, "type": "dirlist"}, subpath
        except:
            continue
    return None, None

def is_directory_listing(text, content_type):
    text_lower = text.lower()
    indicators = [
        "index of /", "directory listing", "parent directory", "directory: /", "folder: /",
        r'<title>index of /', r'<h1>index of /',
        r'<a href="\?c=n;o=d">', r'<a href="\?c=m;o=a">',
        r'<table>.*<tr>.*<td>.*<a href=".*">.*</a></td>.*<td>.*</td>.*<td>.*</td>.*</tr>.*</table>'
    ]
    if 'html' in content_type:
        for ind in indicators:
            if re.search(ind, text_lower, re.I):
                return True
        if re.search(r'<a href="[^"]+\.[a-z0-9]{2,4}"', text, re.I):
            if len(re.findall(r'<a href="[^"]+"', text)) > 5:
                if not re.search(r'<a href="(index\.html|index\.php|default\.html|default\.asp)"', text, re.I):
                    return True
    elif 'json' in content_type:
        try:
            data = json.loads(text)
            if isinstance(data, (list, dict)) and len(data) > 0:
                if isinstance(data, list) and all(isinstance(x, dict) and ('name' in x or 'path' in x) for x in data[:2]):
                    return True
                if isinstance(data, dict) and ('files' in data or 'directories' in data):
                    return True
        except:
            pass
        if any(k in text_lower for k in ['"files"','"folders"','"directories"','"entries"','"name"','"size"']):
            return True
    elif 'xml' in content_type:
        if any(k in text_lower for k in ['<directory>','<file>','<entry>','<item>','<name>']):
            return True
    return False

def generate_html_report(results, domain):
    html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Directory Leak Report - {domain}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #0d1117; color: #c9d1d9; }}
        h1 {{ color: #58a6ff; }}
        .vuln {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 15px; margin: 10px 0; }}
        .type {{ display: inline-block; padding: 2px 10px; border-radius: 12px; font-size: 12px; font-weight: bold; }}
        .dirlist {{ background: #d73a49; color: white; }}
        .s3 {{ background: #f0883e; color: white; }}
        .auth {{ background: #58a6ff; color: white; }}
        .url {{ color: #58a6ff; word-break: break-all; }}
        .meta {{ color: #8b949e; font-size: 14px; }}
        .badge {{ background: #d73a49; color: white; padding: 2px 8px; border-radius: 12px; font-size: 12px; }}
    </style>
</head>
<body>
    <h1>📂 Directory Leak Report</h1>
    <p><strong>Target:</strong> {domain}</p>
    <p><strong>Generated:</strong> {time.ctime()}</p>
    <p><strong>Total Findings:</strong> {len(results)}</p>
    <hr>
"""
    for r in results:
        r_type = r.get('type', 'dirlist')
        type_class = 'dirlist' if r_type == 'dirlist' else 's3' if r_type == 's3' else 'auth'
        html += f"""
    <div class="vuln">
        <div>
            <span class="type {type_class}">{r_type.upper()}</span>
            <span class="badge">Leak</span>
        </div>
        <p><strong>URL:</strong> <span class="url">{r.get('url','')}</span></p>
        <p><strong>Path:</strong> {r.get('path','')}</p>
"""
        if 'auth' in r:
            html += f"""
        <p><strong>Auth Bypass:</strong> {r.get('auth','')}</p>
"""
        html += f"""
        <p class="meta">Found at {time.ctime()}</p>
    </div>
"""
    html += """
</body>
</html>
"""
    return html

def main():
    global PROXY
    log("=== Directory Leak Pro v8.0 - Ultimate Final Edition ===")
    log("Dev: Bima Balance | Team: Ikan Julung Julung")
    
    domain = input("Domain target: ").strip()
    if not domain:
        log("Domain kosong!", "ERROR")
        return
    
    proxy_input = input("Proxy (opsional, format http://127.0.0.1:8080): ").strip()
    if proxy_input:
        PROXY = proxy_input
    
    auth_input = input("Header auth (opsional, key:value): ").strip()
    auth_headers = {}
    if auth_input:
        try:
            k, v = auth_input.split(':',1)
            auth_headers[k.strip()] = v.strip()
        except:
            log("Format header salah, skip", "WARN")
    HEADERS_BASE.update(auth_headers)

    rate_limiter = AdaptiveRateLimiter()
    cb = CircuitBreaker()
    session = get_session(cb, rate_limiter)
    paths = fetch_wordlist()
    param_list = fetch_parameters()
    for p in param_list[:100]:
        paths.append(p)
    paths = list(set(paths))
    log(f"Total path: {len(paths)}, Total parameter: {len(param_list)}")

    subs = get_subdomains(domain)
    if not subs: subs = [domain]
    log(f"Subdomain: {len(subs)}")

    results = []
    lock = threading.Lock()
    total_estimate = len(subs) * min(200, len(paths))
    pbar = tqdm(total=total_estimate, desc="Stream DirLeak", unit="path") if HAS_TQDM else None

    with ThreadPoolExecutor(max_workers=min(len(subs), 15)) as ex:
        futures = {ex.submit(stream_crawl_and_test, sub, session, paths, param_list, results, lock, pbar): sub for sub in subs}
        for f in as_completed(futures):
            try:
                f.result(timeout=60)
            except Exception as e:
                log(f"thread error: {e}", "ERROR")
    if pbar: pbar.close()

    log(f"Selesai, total directory listing: {len(results)}")
    
    # Reports
    with open(REPORT_JSON, "w") as f:
        json.dump({"target":domain,"time":time.ctime(),"findings":results}, f, indent=2)
    
    import csv
    with open(REPORT_CSV, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["url","path","base","type","auth"])
        for r in results:
            w.writerow([r.get('url',''), r.get('path',''), r.get('base',''), r.get('type','dirlist'), r.get('auth','')])
    
    with open(REPORT_TXT, "w") as f:
        f.write("========== DIRECTORY LEAK PRO V8 REPORT ==========\n")
        f.write(f"Target: {domain}\nWaktu: {time.ctime()}\nTemuan: {len(results)}\n")
        for r in results:
            f.write(f"URL: {r.get('url')}\nPath: {r.get('path')}\nBase: {r.get('base')}\nType: {r.get('type','dirlist')}\n")
            if 'auth' in r:
                f.write(f"Auth: {r.get('auth')}\n")
            f.write("-"*40+"\n")
    
    with open(REPORT_HTML, "w") as f:
        f.write(generate_html_report(results, domain))
    
    log(f"Report: {REPORT_JSON}, {REPORT_CSV}, {REPORT_TXT}, {REPORT_HTML}")
    
    if results:
        for r in results:
            if r.get('type') == 's3':
                log(f"VULN: S3 Bucket - {r['url']}", "VULN")
            elif 'auth' in r:
                log(f"VULN: Auth Bypass - {r['url']} (creds: {r['auth']})", "VULN")
            else:
                log(f"VULN: {r['url']} (path: {r['path']})", "VULN")
    else:
        log("Tidak ada directory listing ditemukan", "INFO")

if __name__ == "__main__":
    try: main()
    except KeyboardInterrupt: log("Dibatalkan user", "WARN"); sys.exit(0)
    except Exception as e: log(f"Fatal: {e}", "ERROR"); sys.exit(1)