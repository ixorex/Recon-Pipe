"""Static signature data: CDN/WAF, takeover fingerprints, tech fingerprints, top ports."""

from __future__ import annotations

import ipaddress

# --- CDN / WAF --------------------------------------------------------------------------------
CDN_CNAME = {
    "Cloudflare": ["cloudflare.net", "cloudflare.com", "cdn.cloudflare.net"],
    "Akamai": ["akamai.net", "akamaiedge.net", "akamaihd.net", "edgekey.net", "edgesuite.net",
               "akamaitechnologies.com", "akamaized.net"],
    "Fastly": ["fastly.net", "fastlylb.net"],
    "CloudFront": ["cloudfront.net"],
    "Azure Front Door/CDN": ["azureedge.net", "azurefd.net", "trafficmanager.net"],
    "Google Cloud CDN": ["googleusercontent.com", "googlehosted.com"],
    "Imperva Incapsula": ["incapdns.net", "impervadns.net"],
    "Sucuri": ["sucuri.net"],
    "StackPath": ["stackpathdns.com", "stackpathcdn.com", "hwcdn.net"],
    "Edgio/Limelight": ["llnwd.net", "edgecastcdn.net", "systemcdn.net"],
    "Netlify": ["netlify.app", "netlify.com"],
    "Vercel": ["vercel-dns.com", "vercel.app"],
    "BunnyCDN": ["b-cdn.net"],
}

CDN_HEADERS = {
    "Cloudflare": ["cf-ray", "cf-cache-status"],
    "Akamai": ["x-akamai-transformed", "akamai-grn", "x-akamai-request-id"],
    "Fastly": ["x-fastly-request-id", "fastly-debug-digest"],
    "CloudFront": ["x-amz-cf-id", "x-amz-cf-pop"],
    "Imperva Incapsula": ["x-iinfo", "x-cdn"],
    "Sucuri": ["x-sucuri-id", "x-sucuri-cache"],
    "Azure Front Door/CDN": ["x-azure-ref", "x-msedge-ref"],
    "Vercel": ["x-vercel-id"],
    "Netlify": ["x-nf-request-id"],
    "AWS WAF/ELB": ["x-amzn-requestid", "x-amzn-trace-id"],
    "F5 BIG-IP": ["x-wa-info"],
}
CDN_SERVER = {"cloudflare": "Cloudflare", "akamaighost": "Akamai", "cloudfront": "CloudFront",
              "sucuri": "Sucuri", "big-ip": "F5 BIG-IP", "bigip": "F5 BIG-IP", "ddos-guard": "DDoS-Guard",
              "imperva": "Imperva Incapsula", "netlify": "Netlify", "vercel": "Vercel"}

# Published Cloudflare ranges (subset; https://www.cloudflare.com/ips/) - used for IP-only detection
_CF_RANGES = ["173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
              "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
              "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22"]
CDN_RANGES = {"Cloudflare": [ipaddress.ip_network(c) for c in _CF_RANGES]}


def cdn_from_ip(ip: str) -> str | None:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for name, nets in CDN_RANGES.items():
        if any(addr in n for n in nets):
            return name
    return None


def cdn_from_cname(cname: str) -> str | None:
    c = cname.lower()
    for name, pats in CDN_CNAME.items():
        if any(c.endswith(p) for p in pats):
            return name
    return None


# --- Subdomain takeover (inspired by the public can-i-take-over-xyz list) ----------------------
# service: (cname suffixes, body fingerprint shown when unclaimed)
TAKEOVER = {
    "GitHub Pages": (["github.io"], "There isn't a GitHub Pages site here"),
    "Heroku": (["herokuapp.com", "herokudns.com"], "No such app"),
    "AWS S3": (["s3.amazonaws.com", "s3-website"], "NoSuchBucket"),
    "Azure": (["azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net",
               "blob.core.windows.net", "azure-api.net", "azurehdinsight.net", "azureedge.net"],
              "404 Web Site not found"),
    "Shopify": (["myshopify.com"], "Sorry, this shop is currently unavailable"),
    "Fastly": (["fastly.net"], "Fastly error: unknown domain"),
    "Ghost": (["ghost.io"], "Domain error"),
    "Pantheon": (["pantheonsite.io"], "The gods are wise"),
    "Tumblr": (["domains.tumblr.com"], "Whatever you were looking for doesn't currently exist"),
    "WordPress.com": (["wordpress.com"], "Do you want to register"),
    "Zendesk": (["zendesk.com"], "Help Center Closed"),
    "Surge.sh": (["surge.sh"], "project not found"),
    "Bitbucket": (["bitbucket.io"], "Repository not found"),
    "Netlify": (["netlify.app", "netlify.com"], "Not Found - Request ID"),
    "Readme.io": (["readme.io"], "Project doesnt exist... yet!"),
    "Unbounce": (["unbouncepages.com"], "The requested URL was not found on this server"),
    "Fly.io": (["fly.dev"], "404 Not Found"),
    "Vercel": (["vercel.app"], "DEPLOYMENT_NOT_FOUND"),
    "Webflow": (["proxy.webflow.com", "proxy-ssl.webflow.com"], "The page you are looking for doesn't exist"),
    "Agile CRM": (["agilecrm.com"], "Sorry, this page is no longer available"),
    "Cargo": (["cargocollective.com"], "404 Not Found"),
}


def takeover_service(cname: str) -> str | None:
    c = cname.lower()
    for svc, (suffixes, _) in TAKEOVER.items():
        if any(c.endswith(s) or f".{s}" in c for s in suffixes):
            return svc
    return None


# --- Top 100 TCP ports (nmap top-ports ordering, trimmed) --------------------------------------
TOP_PORTS = [
    80, 23, 443, 21, 22, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080, 1723, 111, 995, 993, 5900,
    1025, 587, 8888, 199, 1720, 465, 548, 113, 81, 6001, 10000, 514, 5060, 179, 1026, 2000, 8443, 8000,
    32768, 554, 26, 1433, 49152, 2001, 515, 8008, 49154, 1027, 5666, 646, 5000, 5631, 631, 49153, 8081,
    2049, 88, 79, 5800, 106, 2121, 1110, 49155, 6000, 513, 990, 5357, 427, 49156, 543, 544, 5101, 144,
    7, 389, 8009, 3128, 444, 9999, 5009, 7070, 5190, 3000, 5432, 1900, 3986, 13, 1029, 9, 5051, 6646,
    49157, 1028, 873, 1755, 2717, 4899, 9100, 119, 37, 6379, 9200, 27017, 11211, 2375, 5601, 9000,
]
COMMON_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind",
    135: "msrpc", 139: "netbios", 143: "imap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
    587: "submission", 873: "rsync", 993: "imaps", 995: "pop3s", 1433: "mssql", 1723: "pptp",
    2049: "nfs", 2375: "docker", 3000: "http-alt", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5601: "kibana", 5900: "vnc", 6379: "redis", 8000: "http-alt", 8080: "http-proxy", 8443: "https-alt",
    9000: "http-alt", 9200: "elasticsearch", 11211: "memcached", 27017: "mongodb",
}
# Ports whose exposure to the internet is a finding by itself
RISKY_PORTS = {
    23: ("Telnet exposed", "high"), 21: ("FTP exposed", "medium"), 445: ("SMB exposed", "high"),
    139: ("NetBIOS exposed", "medium"), 3389: ("RDP exposed", "medium"), 5900: ("VNC exposed", "high"),
    6379: ("Redis exposed", "high"), 9200: ("Elasticsearch exposed", "high"),
    27017: ("MongoDB exposed", "high"), 11211: ("Memcached exposed", "high"),
    2375: ("Docker API exposed (unauthenticated)", "critical"), 3306: ("MySQL exposed", "medium"),
    5432: ("PostgreSQL exposed", "medium"), 1433: ("MSSQL exposed", "medium"),
    2049: ("NFS exposed", "medium"), 873: ("rsync exposed", "medium"), 5601: ("Kibana exposed", "medium"),
}
