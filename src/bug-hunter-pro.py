#!/usr/bin/env python3

"""

╔══════════════════════════════════════════════════════════════╗

║  BUG-HUNTER PRO v2.4 — Stable                                ║

║  github.com/Syamson/bug-hunter-pro                            ║

╚══════════════════════════════════════════════════════════════╝

"""



import argparse, os, re, json, subprocess, sys, time, random, requests

from datetime import datetime

from urllib.parse import urljoin, urlparse, parse_qs

from collections import defaultdict



os.environ["PATH"] = "/usr/local/bin:/usr/bin:/bin:" + os.path.expanduser("~/go/bin") + ":" + os.environ.get("PATH", "")



VERSION = "2.4"

UA = ["Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",

      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"]



class BugHunter:

    def __init__(self, target, output="reports", recon=True, fuzz=False, wordlist=None,

                 vuln=False, xss=False, idor=False, ssrf=False, sqli=False,

                 api=False, cloud=False, git=False, cors=True, ai=False):

        self.target = target.rstrip("/") if target else None

        self.domain = urlparse(target).netloc.replace("www.", "") if target else None

        self.output = output

        self.do = {"recon": recon, "fuzz": fuzz, "vuln": vuln, "xss": xss,

                   "idor": idor, "ssrf": ssrf, "sqli": sqli, "api": api,

                   "cloud": cloud, "git": git, "cors": cors, "ai": ai}

        self.wordlist = wordlist

        self.s = requests.Session()

        self.s.headers.update({"User-Agent": random.choice(UA)})

        self.s.timeout = 10

        self.live = []

        self.urls = []

        os.makedirs(output, exist_ok=True)

    

    def log(self, msg, level="*"):

        icons = {"*": "  [*]", "+": "  [+]", "!": "  [!]", "!!!": "  [!!!]", ">": "  [>]"}

        print(f"{icons.get(level, '  [*]')} {msg}")

    

    def cmd(self, c, t=120):

        try:

            r = subprocess.run(c, shell=True, capture_output=True, text=True, timeout=t)

            return r.stdout.strip()

        except: return ""

    

    def fetch(self, url):

        try: return self.s.get(url, allow_redirects=True, timeout=10)

        except: return None

    

    def save(self, fn, data):

        with open(os.path.join(self.output, fn), "w") as f:

            f.write("\n".join(data) if isinstance(data, list) else str(data))

    

    def load(self, fn):

        p = os.path.join(self.output, fn)

        if os.path.exists(p):

            with open(p) as f:

                return [l.strip() for l in f if l.strip()]

        return []

    

    # ═══ RECON ═══

    def recon(self):

        print(f"\n{'='*50}\n  RECON\n{'='*50}")

        

        # Subdomain

        self.log(f"Subdomain: {self.domain}...", ">")

        subs = set(self.cmd(f"subfinder -d {self.domain} -silent", 180).split("\n"))

        try:

            for e in requests.get(f"https://crt.sh/?q=%25.{self.domain}&output=json", timeout=15).json():

                n = e.get("name_value","").strip().lower()

                if n and self.domain in n and "*" not in n: subs.add(n)

        except: pass

        subs = sorted(s for s in subs if s)

        self.save("1_subdomains.txt", subs)

        self.log(f"Found: {len(subs)}", "+")

        

        # Live filter

        self.log("Live filter...", ">")

        self.cmd(f"cat {self.output}/1_subdomains.txt | httpx -silent -probe -o {self.output}/2_live.txt", 300)

        # Filter host yang benar-benar live (quick probe)

        self.log("Quick probe...", ">")

        truly_live = []

        for h in [x.replace("https://","").replace("http://","").split("/")[0] for x in self.live][:50]:

            code = self.cmd(f"curl -s -o /dev/null -w '%{{http_code}}' --connect-timeout 3 'https://{h}' 2>/dev/null", 8)

            if code and code != "000":

                truly_live.append(f"https://{h}")

        self.log(f"Truly live: {len(truly_live)} hosts", "+")

        self.live = truly_live if truly_live else self.live[:5]

        

        self.live = [h.replace(" [SUCCESS]","").replace(" [FAILED]","").strip() for h in self.load("2_live.txt")]

        self.save("2_live.txt", self.live)

        self.log(f"Live: {len(self.live)}", "+")

        if not self.live: return

        

        # URL gathering

        self.log("URLs...", ">")

        uf = os.path.join(self.output, "3_urls.txt")

        for host in self.live[:50]:

            clean = host.replace("https://","").replace("http://","").split("/")[0]

            for tool in ["waybackurls", "gau"]:

                r = subprocess.run(f"echo {clean} | {tool}", shell=True, capture_output=True, text=True, timeout=60)

                if r.stdout:

                    with open(uf, "a") as f: f.write(r.stdout + "\n")

        self.urls = sorted(set(self.load("3_urls.txt")))

        self.save("3_urls.txt", self.urls)

        self.log(f"URLs: {len(self.urls)}", "+")

        

        # Params

        params = set()

        for u in self.urls:

            for p in parse_qs(urlparse(u).query): params.add(p)

        self.save("4_params.txt", sorted(params))

        self.log(f"Params: {len(params)}", "+")

    

    # ═══ SCAN ═══

    def scan(self):

        if not any([self.do["fuzz"], self.do["vuln"], self.do["xss"], self.do["idor"],

                    self.do["ssrf"], self.do["sqli"], self.do["api"], self.do["cloud"],

                    self.do["git"], self.do["cors"], self.do["ai"]]):

            return

        

        print(f"\n{'='*50}\n  SCANNING\n{'='*50}")

        mods = [k for k, v in self.do.items() if v and k != "recon"]

        self.log(f"Modules: {', '.join(mods)}", ">")

        

        if self.do["fuzz"]: self.fuzz()

        if self.do["vuln"]: self.nuclei()

        if self.do["xss"]: self.xss()

        if self.do["idor"]: self.idor()

        if self.do["ssrf"]: self.ssrf()

        if self.do["sqli"]: self.sqli()

        if self.do["api"]: self.api()

        if self.do["cloud"]: self.cloud()

        if self.do["git"]: self.git()

        if self.do["cors"]: self.cors()

        if self.do["ai"]: self.ai()

    

    def fuzz(self):

        self.log("Fuzzing...", ">")

        wl = self.wordlist

        if not wl or not os.path.isfile(wl):

            home = os.path.expanduser("~")

            defaults = [f"{home}/hunter-data/wordlists/api-endpoints.txt",

                        f"{home}/hunter-data/wordlists/common.txt"]

            wl = next((w for w in defaults if os.path.isfile(w)), None)

        if not wl: self.log("No wordlist!", "!"); return

        self.log(f"Wordlist: {os.path.basename(wl)}", "+")

        for host in self.live[:10]:

            clean = host.replace("https://","").replace("http://","").split("/")[0]

            self.log(f"  {clean}...")

            self.cmd(f"ffuf -u https://{clean}/FUZZ -w {wl} -mc 200,301,302,403 -o {self.output}/fuzz_{clean}.json -of json -t 50 -silent 2>/dev/null", 300)

        self.log("Done", "+")

    

    def nuclei(self):

        self.log("Nuclei (exposures + misconfig)...", ">")

        hosts_file = os.path.join(self.output, "2_live.txt")

        self.cmd(f"cat {hosts_file} | nuclei -silent -o {self.output}/nuclei.txt -t ~/nuclei-templates/http/exposures/ -t ~/nuclei-templates/http/misconfiguration/ 2>/dev/null", 600)

        self.log(f"Findings: {len(self.load('nuclei.txt'))}", "+")

    

    def xss(self):

        urls = [u for u in self.urls if "?" in u][:200]

        if urls:

            pf = os.path.join(self.output, "xss_input.txt")

            self.save("xss_input.txt", urls)

            self.cmd(f"dalfox file {pf} -o {self.output}/xss.txt --silence 2>/dev/null", 300)

    

    def idor(self):

        params = {"id","user","account","uid","profile","order","invoice","number","email","uuid"}

        found = [u for u in self.urls if params & set(k.lower() for k in parse_qs(urlparse(u).query))]

        self.save("idor.txt", found[:200])

        self.log(f"IDOR: {len(found)} URLs", "+")

    

    def ssrf(self):

        params = {"url","redirect","callback","webhook","next","link","uri","dest","target","path","proxy"}

        found = [u for u in self.urls if params & set(k.lower() for k in parse_qs(urlparse(u).query))]

        self.save("ssrf.txt", found[:200])

        self.log(f"SSRF: {len(found)} URLs", "+")

    

    def sqli(self):

        params = {"id","page","product","cat","category","article","news","user","order","query"}

        found = [u for u in self.urls if params & set(k.lower() for k in parse_qs(urlparse(u).query))]

        self.save("sqli.txt", found[:200])

        self.log(f"SQLi: {len(found)} candidates", "+")

    

    def api(self):
        self.log("API Discovery (curl)...", ">")
        paths = ["swagger.json","swagger","api/docs","graphql","openapi.json",
                 "v1","v2","api/v1","api/v2","api/health","docs","rest/v1"]
        found = []
        for host in self.live[:20]:
            clean = host.replace("https://","").replace("http://","").split("/")[0]
            for p in paths:
                code = self.cmd(f"curl -s -o /dev/null -w '%{{http_code}}' --connect-timeout 3 'https://{clean}/{p}' 2>/dev/null", 8)
                if code and code.isdigit() and code != "000" and code != "404":
                    found.append(f"https://{clean}/{p} [{code}]")
        self.save("api.txt", found)
        self.log(f"API: {len(found)} endpoints", "+")

    def api(self):
        self.log("API Discovery (curl)...", ">")
        paths = ["swagger.json","swagger","api/docs","graphql","openapi.json",
                 "v1","v2","api/v1","api/v2","api/health","docs","rest/v1"]
        found = []
        for host in self.live[:20]:
            clean = host.replace("https://","").replace("http://","").split("/")[0]
            for p in paths:
                code = self.cmd(f"curl -s -o /dev/null -w '%{{http_code}}' --connect-timeout 3 'https://{clean}/{p}' 2>/dev/null", 8)
                if code and code.isdigit() and code != "000" and code != "404":
                    found.append(f"https://{clean}/{p} [{code}]")
        self.save("api.txt", found)
        self.log(f"API: {len(found)} endpoints", "+")
        

        self.save("api.txt", found)

        self.log(f"API: {len(found)} endpoints", "+")

    

    def cloud(self):

        base = self.domain.split(".")[0] if self.domain else "test"

        found = []

        for b in [base, f"{base}-prod", f"{base}-dev"]:

            url = f"https://{b}.s3.amazonaws.com"

            resp = self.fetch(url)

            if resp and resp.status_code != 404:

                found.append(f"{url} [{resp.status_code}]")

        self.save("cloud.txt", found)

        self.log(f"Cloud: {len(found)} buckets", "+")

    

    def git(self):

        paths = ["/.git/config","/.git/HEAD","/.env","/.env.backup","/backup.zip","/wp-config.php.bak"]

        found = []

        for host in self.live[:30]:

            clean = host.replace("https://","").replace("http://","").split("/")[0]

            for p in paths:

                url = f"https://{clean}{p}"

                code = self.cmd(f"curl -s -o /dev/null -w '%{{http_code}}' --connect-timeout 5 '{url}' 2>/dev/null", 15)

                if code == "200":

                    found.append(url)

                    self.log(f"  EXPOSED: {url}", "!!!")

        self.save("exposed.txt", found)

        self.log(f"Git/Env: {len(found)} exposed", "+" if found else "!")

    

    def cors(self):

        found = []

        for host in self.live[:30]:

            clean = host.replace("https://","").replace("http://","").split("/")[0]

            hdr = self.cmd(f"curl -sI --connect-timeout 5 'https://{clean}' 2>/dev/null | grep -i 'access-control-allow-origin'", 10)

            if hdr and "*" in hdr:

                found.append(host)

        self.save("cors.txt", found)

        self.log(f"CORS: {len(found)} misconfig", "+" if found else "!")

    

    def ai(self):

        ai_map = {"chat.openai.com":"ChatGPT","claude.ai":"Claude","gemini.google.com":"Gemini",

                  "copilot.microsoft.com":"Copilot","meta.ai":"Meta AI"}

        found = [f"{n}: {h}" for h in self.live for d, n in ai_map.items() if d in h]

        self.save("ai.txt", found)

        if found:

            for f in found: self.log(f"  {f}", "+")

    

    # ═══ REPORT ═══

    def report(self):

        print(f"\n{'='*50}\n  REPORT\n{'='*50}")

        ts = datetime.now().strftime("%Y%m%d_%H%M%S")

        files = ["1_subdomains.txt","2_live.txt","3_urls.txt","4_params.txt",

                 "nuclei.txt","idor.txt","ssrf.txt","sqli.txt","api.txt","cloud.txt","exposed.txt","cors.txt","ai.txt"]

        stats = {f.replace(".txt",""): len(self.load(f)) for f in files}

        

        # TXT report

        txt_file = os.path.join(self.output, f"summary_{ts}.txt")

        with open(txt_file, "w") as f:

            f.write(f"BUG HUNTER PRO v{VERSION} — {self.domain}\n")

            f.write(f"{'='*50}\n")

            for k, v in stats.items():

                f.write(f"{k}: {v}\n")

        self.log(f"Report: {txt_file}", "+")

        

        # Print summary

        print(f"\n  Sub:{stats['1_subdomains']} | Live:{stats['2_live']} | URLs:{stats['3_urls']} | Params:{stats['4_params']}")

        print(f"  Nuclei:{stats['nuclei']} | IDOR:{stats['idor']} | SSRF:{stats['ssrf']} | SQLi:{stats['sqli']}")

        print(f"  API:{stats['api']} | Cloud:{stats['cloud']} | Git:{stats['exposed']} | CORS:{stats['cors']}")

    

    def run(self):

        if not self.target: return

        print(f"\n╔══════════════════════════════════════╗\n║  BUG-HUNTER PRO v{VERSION} — {self.domain[:30]}\n╚══════════════════════════════════════╝")

        

        if self.do["recon"]: self.recon()

        else:

            self.live = self.load("2_live.txt")

            self.urls = self.load("3_urls.txt")

            if not self.live or not self.urls:

                self.log("No existing data. Run recon first.", "!"); return

            self.log(f"Loaded: {len(self.live)} hosts, {len(self.urls)} URLs", "+")

        

        self.scan()

        self.report()



def main():

    p = argparse.ArgumentParser(description=f"Bug-Hunter Pro v{VERSION}")

    p.add_argument("target", nargs="?", default=None)

    p.add_argument("-o", "--output", default="reports")

    p.add_argument("--skip-recon", action="store_true", help="Pakai data yang sudah ada")

    p.add_argument("--fuzz", action="store_true")

    p.add_argument("--wordlist")

    p.add_argument("--vuln", action="store_true", help="Nuclei scan")

    p.add_argument("--xss", action="store_true")

    p.add_argument("--idor", action="store_true")

    p.add_argument("--ssrf", action="store_true")

    p.add_argument("--sqli", action="store_true")

    p.add_argument("--api", action="store_true")

    p.add_argument("--cloud", action="store_true")

    p.add_argument("--git", action="store_true")

    p.add_argument("--cors", action="store_true", default=True)

    p.add_argument("--no-cors", dest="cors", action="store_false")

    p.add_argument("--ai", action="store_true")

    p.add_argument("--all-scan", action="store_true", help="Semua modul scan")

    args = p.parse_args()

    

    if not args.target:

        p.print_help()

        return

    

    all_scan = args.all_scan

    BugHunter(

        target=args.target, output=args.output,

        recon=not args.skip_recon,

        fuzz=args.fuzz or all_scan, wordlist=args.wordlist,

        vuln=args.vuln or all_scan, xss=args.xss or all_scan,

        idor=args.idor or all_scan, ssrf=args.ssrf or all_scan,

        sqli=args.sqli or all_scan, api=args.api or all_scan,

        cloud=args.cloud or all_scan, git=args.git or all_scan,

        cors=args.cors, ai=args.ai or all_scan,

    ).run()



if __name__ == "__main__":

    main()
