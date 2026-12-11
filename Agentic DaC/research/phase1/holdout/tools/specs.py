# Held-out labels (v1). Focus types only: md5, sha1, sha256, ipv4, domain.
# Written by reading each article (tools/candidates.py lists every hash-, IP- and
# domain-shaped value with its line) BEFORE the extractor was run on these articles.
# Same rule as the v1 test set: keep only values the attacker controls or created.
# H("sha256", text) collects every 64-hex value from a block that was read and
# checked by hand to hold only IoCs (long IoC lists and tables).

A("509bdddb69", "NemesIIS (CVE-2026-142748) exploitation, honeypot upload", True,
  iocs=[("143.246.211.95","ipv4","source of the exploit and malware upload"),
        ("64.204.80.111","ipv4","hosts the payload VMware.exe")],
  excluded=[("sans.edu","author's affiliation")])

A("eb9de4818a", "Retadup worm spreading CoffeeLoader", True,
  iocs=[(d,"domain","Retadup C2") for d in ["alphanoob.com","newblackage.com","newminersage.com","radnewage.com","minernewage.com",
         "rad2016.publicvm.com","radpal.publicvm.com","roro2016.linkpc.net"]] +
       [("noobminer.newblackage.com","domain","Retadup C2 host seen in traffic"),
        ("internet-speed-check.com","domain","CoffeeLoader C2"),("api.internet-speed-check.com","domain","CoffeeLoader C2 host seen in traffic"),
        ("rurjfvn.rs","domain","hosts CoffeeLoader files")] +
       [(h,"md5","CoffeeLoader DLL") for h in ["2272dde17925d6179bea6fcf4d543d20","dce55eec553f6af16ba6481eaacb8638","449c9e8bc6eb308aa3c46c88959e1a4f"]] +
       [(h,"md5","CoffeeLoader NSIS installer") for h in ["58886d45a0c5e802a5d0a7545c36112d","cca710c5455c1fe2732771afbac16a09"]],
  excluded=[("00000000000000000000000000000000","placeholder md5 parameter in a request"),
            ("d7785198d9341310978e4cedc7bdb735","x-content-md5 response header; the article does not present it as a file IoC"),
            ("a21251838432306f2cd2540593656b9e","encryption key"),("2026f751079659cf71c7ba64b345c12a","encryption key"),
            ("fd0c7ee872277f33e3335530299b836a","bot ID in a URL path"),
            ("62327438664878386332786c5a5841744e6a41774d4441774c584e735a575677","hex-encoded command data"),
            ("1.6.4.0","WinHttp version number"),("a.nel.cloudflare.com","Cloudflare reporting endpoint")])

A("39c517c1fc", "Caspian Raven", True,
  iocs=[(ip,"ipv4","Caspian Raven infrastructure") for ip in ["5.180.20.229","45.11.181.125","185.32.124.201","185.120.78.88","143.20.97.146","46.30.188.124"]] +
       [("regiontoday.com","domain","C2"),
        ("5dfa47b84bb4738e7ec7b38c9bf853bb","md5","malicious Word document"),("4cd50ab93b32ec271abf5d7248a31d8f","md5","download.py mailbox downloader")],
  excluded=[("145.224.109.36","Starlink address marked benign by the article"),("127.0.0.1","loopback"),
            ("63680900b42bf3f41f71c3a4cff80e15","plink.exe, marked benign"),("bccf1142ac13d64ffcdc03524654dce6","cloudflared installer, marked benign"),
            ("aad3b435b51404eeaad3b435b51404ee","empty LM hash constant in code"),("download.py","file name")])

A("5ff0b7e6e1", "Neural Override Python RAT", True,
  iocs=[(h,"sha256","Neural Override sample") for h in H("sha256")],
  excluded=[("manybot.io","consumer bot-building service"),("your-c2.com","placeholder domain"),
            ("api.telegram.org","legitimate service"),("openrouter.ai","legitimate service"),("192.168.1.0","private range placeholder")])

A("32fe209d75", "Exploitation of unpatched Danfoss controllers", True,
  iocs=[("178.83.226.215","ipv4","exploitation source"),("37.16.75.128","ipv4","exploitation source")])

A("8efd85fa75", "zotero-mcp-server PyPI compromise", True,
  iocs=[("adoptionsanjose.com","domain","macOS C2"),("asia.adoptionsanjose.com","domain","macOS C2"),("usa.adoptionsanjose.com","domain","macOS C2")] +
       [(h,"sha256","malicious package or payload file") for h in [
        "52579605c381d1b9495d09883ff49f566dcc24a7fd07c5d9bd04c6ea54f5fc3f","c30db997a89d9f87e3e1ff4ee0f4cc94deb5d07147e612e60871a9406a1d89ca",
        "28ad6d142b864e819c0081d17d34c98365884389526dcbdfc26b128a66aeebb7","2d6a46aa4eb0dd75c1632233c8eed50fd4c0a6c73919d99a188b9fb99af901f7",
        "f6deea19a7d89a672b3e8ae46c8116a665143b821ff86c1d9a2feb4536c3d347","23cddc69bc200de9fc08db3c6f4f902f18334425bbb938967a13126337d1667d",
        "8eb4b930c8cb3a06aab35e480da59cfd60299c6256c6aeebbf8bdfc46da0ae00","1f1c1f526d74e11d46451a825d3193e41ffa20844bd954dca7005965df1a35a7",
        "d5d15ed06f09f794528e62d129bb87e32dfef12adc7e6be3a2b8829e665e76a8","2fa5f2d961d8b3cf0e6a8342f28af285678ff92e32fb0260aa7a93b585c1a7d1"]],
  lookalikes=[(h,"docker_digest") for h in ["acd96eea20faaf6082aa1395fba400dd3ffcf447483e55e971469deac1e6f5b5","ebaa4a2e0fad4f203265867743f8a943b81c22568c3b290909f9d6cf73ae2676",
        "7b9ea0aa53dba6f2f278e91a4eff724814399f3f92ea6d27aa2c84d9b7faf659","c1f87925bdd6a38f5c3fdb7bec35e805a0908f196b5bb7b971d5af44ed7a9edc",
        "cc53f163845b888694bad1d7bcd002c777a303df2b15dba55571872b822c0288","092c404da6c19901dcbd38b0f65d9f9f74268339555d875edb27b89e0d3e7954",
        "aeb9a9dffb6d72a43cd1f21cb5bac37b319a9db2505c9111b4904f2862aeb9ed"]] +
       [(h,"git_commit") for h in ["438955bcdd6fb7b80cae6da2c6fcc4eda19a9c1d","5ee06c5ef648f20c4e648c6eba27a8734b93e684","43e94049b244f6829a5b90e384ed685a3353b1d2"]],
  excluded=[("a97fa400c013850e79b86eb2280d37f7613e331a02061734dda70419f02db97b","digest of the clean 0.18.0 image"),
            ("1234567890abcdef1234567890abcdef","hard-coded AES key"),("083f607ec91b5e6504bfe60f1c28651d9fd0154cd5d82272ba112fdeb046b112","campaign ID sent to C2"),
            ("5190ef1733183a0dc63fb623357f56d6","API key sent to C2"),("185.199.109.133","GitHub address"),("1.1.1.1","public DNS resolver"),
            ("raw.githubusercontent.com","legitimate service"),("ghcr.io","legitimate service")])

A("4edbbf511c", "PHANTOMPULSE (blockchain C2 resolver)", True,
  iocs=[("6dcf6401113111e7b4991efbcbb1735f5abe84a7ea2b866ccda10daf80f86820","sha256","PHANTOMPULSE loader"),
        ("2ba84f218b65b2f15a8514c0b2ac530f490576d3f083139bf4267c150facf002","sha256","PHANTOMPULSE v2"),
        ("1d9f89f590f68f12126c1196ed5520c1bf40eb2631392497a55d109e3cec32ed","sha256","embedded PSBridge helper"),
        ("fddddee32.com","domain","C2 (embedded fallback)"),("panel.fefea22134.net","domain","C2 in earlier sample"),("sergifdhs.com","domain","C2 announced on chain")],
  excluded=[("6c1aa12ef380696cbe120249c81f8693f0ba94158b348de81db6c6ca4a670d9b","HMAC secret"),
            ("094394f8e27f01e1ce08c1cb098ebf6d4f0b13342a1b04d01feb7c50ea7d0bdf","derived key"),
            ("5003bee99a8ec49f08758a638b547012586cdf3fc19d051898c7c99ea5f231d8","blockchain transaction hash"),
            ("371423aa899b5a97f88c983a297b5efb458901c640b0cb36b5cee0e16ccb5cfb","blockchain transaction hash"),
            ("b18eca22c43a34021d885c63340e81f4d5a6a68e","wallet address (0x-prefixed), not a SHA-1"),
            ("eac6b7292ee5745bf5c184bca2f8764e","nonce"),("eth.blockscout.com","legitimate block explorer")])

A("9327bd5edc", "Gorbag", True,
  iocs=[("c17369b4b49113d07f080df832e218156fb0940f","sha1","spearphishing email"),("a5e0a82bf6cc302a20d917235643b748f73fcc27","sha1","Prime ReverseShell"),
        ("e27e0d0a4b308f9b6b0469159931eb5e343e7ff8","sha1","XLS lure document"),("0589d2079fbef814dc7bb95c4b3b555c8b933af6","sha1","malicious RAR archive"),
        ("89.44.9.186","ipv4","Prime ReverseShell C&C"),("142.111.194.73","ipv4","BeautyStealer exfiltration server")],
  excluded=[("psw.agent.ma","detection name")])

A("ccf02002c5", "Custom HTTP/3 RATs targeting Southeast Asian governments", True,
  iocs=[(h,"sha256","sample from the IoC list") for h in H("sha256")] +
       [("27.254.164.212","ipv4","C2"),("27.254.164.209","ipv4","C2")] +
       [(d,"domain","C2") for d in ["www.maui-cocktailbar.com","ads-edge.com","www.wkuyda.com","www.thailisting.net","www.yangon.it.com",
                                     "www.cloudflacecdn.com","www.police.gr.com","www.investigationj6.com","www.sacofficegov.com"]],
  excluded=[("go.dev","reference link")])

A("cc476113ce", "Mops Stealer via fake GitHub repositories", True,
  iocs=[("eaf076cc15a3e247fbba3687817919dd","md5","sample 1"),("65e7c633d8379100b66411a57994d9b6ad75bbb0","sha1","sample 1"),
        ("548bf4f4baf538e7edab61afa5d56aa0e7fd1b55c23dae3b0670b1a9a66d6a53","sha256","sample 1"),
        ("30b2e4bf1ebd6a403710fc6302d17a2f","md5","sample 2"),("1159ebd88c5f01ded940904ab1e9c43a2ed9552a","sha1","sample 2"),
        ("9cfbc29f6d8e2487da7a477186963b8c1074b506e1251902c00b87f027af6b3a","sha256","sample 2"),
        ("b00b1b2755b69e3fe698e052db56b189","md5","sample 3"),("8330c2b5890342a3d7a6b90ada3b151e9e8e2374","sha1","sample 3"),
        ("83923ae73da008cd76e3691a1c69e8214651c9cf43e2eee556f6226ca7df751b","sha256","sample 3"),
        ("192.162.199.167","ipv4","C2"),("moooooooooooops.cv","domain","C2")],
  lookalikes=[(h,"imphash") for h in ["8ef73520e5e42f4419f731430f9599fc","694a10f92efdb5ba9c32ad08fff67a41","ec2911b0f43fdaaf9445e393e23df70c"]] +
             [(h,"section_hash") for h in SECTION_HASHES],
  excluded=[("3251aa5755006963048b3806fe31d71d","AES key"),("duckdns.org","dynamic DNS provider (DGA subdomains not listed)"),
            ("github.com","legitimate service"),("battle.net","legitimate service"),("mail.ru","legitimate service")])

A("85687e72b8", "PhantomNet backdoor (links to EAGERBEE, ShadowRelay)", True,
  iocs=[(h,"md5","implant or tool") for h in H("md5")] +
       [(ip,"ipv4","C2 or tunnel server") for ip in ["5.39.253.206","107.148.37.48","176.32.39.195","45.89.229.19","82.25.35.104","38.180.38.218"]] +
       [("top.argshipgis.com","domain","EAGERBEE C2"),("top.glongtim.com","domain","C2"),("seat.glongtim.com","domain","C2")],
  excluded=[("x.bb","part of an AES key string"),("backgrounddesktop.cc","source file name"),("mscoree.cab","file name"),("kaspersky.com","vendor contact")])

A("3c747f9e42", "Roblox-themed infostealer browser extensions (YouTube campaign)", True,
  iocs=[(h,"sha256","extension, launcher or payload") for h in H("sha256")] +
       [(d,"domain","distribution site or C2") for d in DEFANGED_DOMAINS if d != "github.com"],
  excluded=[("b145a8e3a125c81afb2032a1b120f5d2","nonce"),("github.com","legitimate service"),
            ("chatgpt.com","targeted legitimate site"),("openai.com","targeted legitimate site"),("anthropic.com","targeted legitimate site"),
            ("auth.roblox.com","targeted legitimate site")])

A("5a7ed17ece", None, False, excluded=[("metnir.com","researcher credit"),("xint.io","researcher credit")])
A("7b2ff2109b", None, False, excluded=[("iis2bleed.com","researcher disclosure site"),("asp.net","product name")])
A("885d13a5f0", None, False)
