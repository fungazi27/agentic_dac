# Held-out labels (v2). Focus types only: md5, sha1, sha256, ipv4, domain.
# Written by reading each article (tools/candidates.py lists every hash-, IP- and
# domain-shaped value with its line) BEFORE the extractor was run on these articles.
# Same rule as v1: keep only values the attacker controls or created. As in v1,
# hashes of attacker TLS/RDP certificates count; public services, public
# Yggdrasil peers, and renamed legitimate binaries do not.
# H(kind) collects every value of that length from an article whose hex values
# were all checked by hand to be IoCs; DEFANGED_IPS / DEFANGED_DOMAINS likewise.

A("6da5018ecf", "CyberAv3ngers", True,
  iocs=[(h,"sha256","attacker RDP certificate") for h in H("sha256")] +
       [(ip,"ipv4","CyberAv3ngers infrastructure") for ip in DEFANGED_IPS if not ip.endswith(".0")],
  excluded=[("88.80.150.0","network address of a /24"),("185.82.73.0","network address of a /24"),
            ("175.110.121.0","network address of a /24"),("asp.net","technology name")])

A("918174e484", "OPTIMJACK", False)

A("510cee7774", "AuditTeam / OpsAgent", True,
  iocs=[("d19v1tntmz2i98.cloudfront.net","domain","C2"),("d35htktbyt7nxc.cloudfront.net","domain","C2"),
        ("157.20.104.111","ipv4","C2"),("109cdc24ccd4872a3e4bf6f2d4f3c3d4","md5","driver dropped by the attacker (listed under IoCs)")],
  excluded=[("f4bb8c7e15d8b98d535eb20b09176b3d","value hashed to make an AES key"),("dbdigest.com","reporting site"),
            ("github.com","legitimate service")])

A("e8de38078d", "Operation ShadowCloud / GraphDoor", True,
  iocs=[(h,"md5","malicious file") for h in ["14ec33ea808e697870d00c5e434c2952","e9d4081fac4a5111e6856f333d490439",
        "d89b2fe0759df2d534e7a728700a6f8c","b4956b230d296cb4b015b42b11d80e32","32151547d912488ac5242731057170a3",
        "733f8002aa9531b25384c0014d15cc1f","91bee19d31d32346cd4d1febb4308606","45b3aa39bc33528650d9181cd946b2df",
        "9a5e0ab7466594dcf46943c413db7b81"]] +
       [(ip,"ipv4","proxy / C2 server") for ip in DEFANGED_IPS] +
       [("buildersemp.sharepoint.com","domain","attacker SharePoint site used for C2"),
        ("cskautogo.sharepoint.com","domain","attacker SharePoint site used for C2"),
        ("ms.twnic.top","domain","C2"),("twnic.top","domain","Cobalt Strike C2"),("ekmt.tw","domain","Cobalt Strike C2")],
  excluded=[("86a46af43e18288e1df439b2a9a6f7ca","renamed legitimate Avast component"),
            ("login.microsoftonline.com","legitimate service"),("graph.microsoft.com","legitimate service"),
            ("main.pusher.ably.net","legitimate service"),("sharepoint.com","legitimate service"),
            ("dedicated.com","hosting company name"),("kaspersky.com","vendor contact"),("js.map","file name")])

A("a731319ae3", "Turla Cereal", False,
  excluded=[])

A("a9c6a0863b", "SlippyNunchucks", True,
  iocs=[("8a60a8e90e1f5f08f28fe5a6dd57bd686c20dc23","sha1","DarkVigil implant"),
        ("3e16ba611782af6e45576d390488d28fd676bade","sha1","DarkVigil implant")] +
       [(ip,"ipv4","staging / bootstrap server") for ip in DEFANGED_IPS] +
       [(d,"domain","attacker domain") for d in ["sogou-cdn.com","blog.wangmengfun.top","update.mssproxy.net",
        "img.fusfun.top","dev.soft-png-cdn.com"]],
  excluded=[("f4e0b9a3b3fa449dfc77a596b44b4560b4d05a57","legitimate Tencent certificate"),
            ("79188c8de2378b437d39e867475c5b4714a0d7c9","legitimate signed Adobe binary"),
            ("config.pinyin.sogou.com","legitimate service the attacker hijacked"),("tawk.to","legitimate service")])

A("4eda8a6978", "MythicRatatoskr (UAC-0099 / Sandworm)", True,
  iocs=[(h,"sha1","MythicRatatoskr or SOCKS5 tool") for h in H("sha1")] +
       [("uztickets.com","domain","MATCHWOK C&C"),("egyptanimals.com","domain","hosted the downloader payload")],
  excluded=[(ip,"public Yggdrasil peer") for ip in DEFANGED_IPS] +
           [(d,"public Yggdrasil peer") for d in DEFANGED_DOMAINS if d not in ("uztickets.com","egyptanimals.com")] +
           [(h,"Yggdrasil peer public key") for h in H("sha256")] +
           [("51.15.204.214","public Yggdrasil map site"),("127.0.0.1","loopback"),
            ("microsoft.net","path segment"),("adomd.net","path segment")])

A("0a281e08dc", "APT29 watering holes", True,
  iocs=[("109.104.106.107","ipv4","hosts the fingerprinting script")] +
       [(d,"domain","attacker or compromised delivery infrastructure") for d in DEFANGED_DOMAINS],
  excluded=[("america250.org","legitimate site proxied by the attacker"),("139.0.0.0","Chrome version"),
            ("libexploit.so","file name"),("com.android.chrome","package name")])

A("5d09561e72", "Volant Manticore", True,
  iocs=[(h,"sha256","malicious file or RMM installer delivered by the attacker") for h in H("sha256")] +
       [(ip,"ipv4","attacker infrastructure") for ip in DEFANGED_IPS] +
       [(d,"domain","attacker infrastructure") for d in DEFANGED_DOMAINS
        if d not in ("files.catbox.moe","www.dropbox.com","protonmail.com","proton.me")],
  excluded=[("files.catbox.moe","legitimate file host"),("www.dropbox.com","legitimate service"),
            ("protonmail.com","email provider"),("proton.me","email provider"),("10.40.0.174","private address"),
            ("hnrhw9.zip","file name")])

A("8cf8fd9870", "CopperDragon / Sparrow framework", True,
  iocs=[(h,"sha256","malware, tool or attacker TLS certificate") for h in H("sha256")] +
       [("760be920fad07881b8ce9d94e074a35b4f806717","sha1","attacker certificate fingerprint"),
        ("de32c58a8087cc4f24b9eb65c8ff4516f0f65f13","sha1","attacker certificate fingerprint")] +
       [(ip,"ipv4","attacker infrastructure") for ip in DEFANGED_IPS] +
       [(d,"domain","attacker infrastructure") for d in DEFANGED_DOMAINS],
  excluded=[("4872589ca964eac0776b1e9617e9813cb1da49dc","certificate serial number"),
            ("20a61422b0352cfc9ef688dc800bcdf810f1fe7d","certificate serial number"),
            ("127.0.0.1","loopback"),("8.8.8.8","public DNS resolver in a certificate subject")])

A("75f5e32348", "tensorlake npm compromise (Shai Hulud)", True,
  iocs=[("25a0735d0db7dc40e5d45ce42d9c106067e6a66e184d967cfecfab17c3bcb5ef","sha256","setup.mjs"),
        ("b50a00900399ba99fb6ce1fc151519cb99d44320ef2a631f2237e1aea0ad6fec","sha256","Math_Symbol.js"),
        ("iseekaigogo.com","domain","C2")],
  excluded=[("b614155fd88114d40549b259457bcf921df091b9","Ethereum contract address"),
            ("779f83ae56309682bedb04816c19d358c4b21040","Ethereum wallet address"),
            ("eth.llamarpc.com","public RPC service"),("rpc.ankr.com","public RPC service"),
            ("ethereum.publicnode.com","public RPC service")])

A("7f728080b0", "Microsoft agent-framework PyPI compromise", False,
  excluded=[("webhook.site","legitimate service used for exfiltration"),("169.254.169.254","cloud metadata endpoint"),
            ("106.13.0.0","version number"),("management.azure.com","legitimate service"),("vault.azure.net","legitimate service")])

A("b63fc48dd6", "NemesIIS honeypot update", False,
  excluded=[("asp.net","technology name"),("sans.edu","author's affiliation")])

A("dd636aac1d", "NemesIIS post-exploitation", True,
  iocs=[(h,"sha256","file observed in NemesIIS intrusions") for h in H("sha256")] +
       [(ip,"ipv4","payload host") for ip in DEFANGED_IPS] +
       [(d,"domain","payload host") for d in ["near-copper-alligator.myfilebase.com","localaiphotoshop.com",
        "un.info.np","docushare.b-cdn.net"]],
  excluded=[("filebin.net","legitimate file host"),("xmr-eu1.nanopool.org","public mining pool"),
            ("asp.net","technology name"),("microsoft.net","path segment"),("abc.zip","file name")])

A("ab680f5417", "", False)
A("6514646cf0", "", False, excluded=[("thi.ng","project name")])
A("7839b73b78", "", False)
