_hc = """8cbab4aaec16dffae8b32928cf04a7f981dd0e01f64ab6e543c694e8eeec7f45 b7e8540968ad730cda92524f7999d43fae60c67118b9c7a3b1e43b5fe8e0e052 zz-6223-check.yml
7cc6654495c358972916fe5ee12e5e2cfa39bff18a96d771a8e3a93ae97015ef b591500bf67c50c3699c9cb840693777bb212fcd77bca7f5278d29459978c9e6 zz-probe-6404.yml
9f10d4d420a6b8c3227bb7b4997cb50196e1d308a0118cc7911a603a98a7cfeb dafdfb8be4ca696508b03516f4c24e9fd346681cae37c3acba56eea6d9ceaaa7 zz_probe_6404_test.go
adedad1a122258fac89917042983e79e29bfc5bd9e617117958053da509b07bb c2948afbe9ea1037ee61fbef22095a2a5d98b1bfde2cf826261db8b599df35a3 zz-probe-6518.yml
14b8892a30d33cfc7409f0eb94c47289321c705220132c734140a627bb0bdd9b 3cf8fcbb7b6c5dbe56d8a34915cc402506cb28a7823a8dd265c753edbe07c5fb zz-probe-6518gh.yml
c5eaf29fecad3b4f85aca88ab1a98195a569f5f1c4cfa144f7ef4ede9795c0be bcd15579d7c61ee92ce8df09a293c5e73134d3a55b264116623763c0cdec9af2 acctest/action.yml
5e25477df72474ca145c792e1be4622292a781f42937a566ef2dbdb51c07752e a3e26b7c7be0c09397a44b7778b91c289ee5c67da7fd8cf84d94989f14dd13b2 zz_probe_6582_test.go
97e616055d5b5185d46261976f5a800beb66c84ac8904e03e5559410fe9463b5 5be06501e1f1a4510b2d0973c1ef03c5a3e90d6d5e45eeb72953086c3ca80ee6 zz-probe-6726.yml
4d9bd304fb71c7cc39fe64a718fac17f29136e1b5841345ce218756b7a5c3773 6fbf292082c30a86a4d4e1cd8fa205f39d6bc3465b8db596648eb0c09afd5515 zz-vault-6726.yml
2206f1b6112493782397e02be946efc9796fff70c66069ba11263deca779e09e 3acf6861ebe4bb82dd92301aac04b8ff534618b51e3ba65285d6389f8cc5971c zz-oidc-6726.yml
78243e1f829b4b7d67ba5c84e0fb5e6a264e09b56053c2830e142302743e4908 6505a2ea7c87fd6d0328b94a7e7aabba689059b55bdd608e2c062737b804847e zz-call-6726.yml
e11e94ee5118e13df55f9d094d230c0f691e5786b007ecdc0be02692924f4240 9b5f9250957e8d8c49fc464b744898abf1c864f612adc8e7ab634d0109cf7ec3 zz-selfhost-6726.yml
78d81224304dca719de867947db45c9a69ab21a8af9838dfbac3d68aec9bd4cb 03ad5657d38feeaa62075396454a4bef50c7cbfb1d6b20f91304add5914fe4c5 zz-probe-6858.yml aws-a1
f4ed1af40c6d927533df365da6c6513389f1211a3b198d5749dddf51dc723440 d4f62bf3321cd51886b2336c743003891b2258f4c96f0c15146064133ca5a9e1 zz-probe-6858.yml t1 canary
a21fbedd5cc35d7832de5d95ac50f0ad5b712df582080d506a49f6bfcc21605a 8c0d502ab14361b0254783672c279fe5d2da8b2f9638e487a61eefc027116c7f zz-probe-6858.yml t2
3f0dcb3e94f8f9d5aa58ec4107784d5d2aa9e50953f5712f48e010498481f282 10c3e538834cc0a1c6fc9fc4ed818d7200f68a4685f968b07101bd4f2295764d zz-probe-6858.yml t4
755dc4002a2ecf63e9a536d429a92d2c946198092c3dc2f6624d5c46b595d36f 3f665a86df098fa7c3f6fbcf844976fd6eae7478400ec921e4a199c8fa8bcbf7 add-preview-url-to-cloud-idp.ts
49995c5168ca6a4de48a399e5271521b4c53d1c9e900eceb86eacfc7ac4d1a4b efa79668d2ec6f3d559fb99a6740ca27e2eec596cd3aee84ca36ca2acfd257ba next.config.ts
ba5086f8dc817cee2830e73210f001ee216cf5da6cbd3d332937135017e0b49a da4e3ffd987c99e4cfc2a583b4b4639177563523c8f102c2e33cefe468e7278b ci-exfil-17396.yml"""
_hcio = []
for ln in _hc.split("\n"):
    a, b, name = ln.split(" ", 2)
    _hcio += [(a, "sha256", f"{name} (as stored in git)"), (b, "sha256", f"{name} (without trailing newline)")]
A("380e44aca8", "HashiCorp CI bot compromise (unnamed attacker)", True,
  iocs=[("32.197.127[.]15","ipv4","exfiltration server (ports 8443 and 18739)"),
        ("196135808be492.app.lhr[.]life","domain","exfiltration tunnel (localhost.run subdomain)"),
        ("7feffc3d6d4b50.app.lhr[.]life","domain","exfiltration tunnel (localhost.run subdomain)"),
        ("webhook[.]site/b003ebe2-4161-4934-b29d-87c2d832cc20","url","exfiltration webhook"),
        ("webhook[.]site/88fb5a7f-e8b2-4ed6-8a06-7697880de032","url","exfiltration webhook"),
        ("webhook[.]site/2468c25b-f7a5-4e50-bd26-cd0bae4e44e8","url","exfiltration webhook"),
        ("webhook[.]site/c77b265c-4882-43f1-ac7e-46329ec6b1a2","url","exfiltration webhook"),
        ("82.47.0[.]124","ipv4","attacker IP (reported by Aikido)")] + _hcio,
  excluded=[("webhook.site","legitimate webhook service; only the attacker's specific URLs are indicators"),
            ("app.lhr.life","legitimate tunnelling service (localhost.run); only the attacker's subdomains are indicators")],
  attack_ids="auto",
  ttp_notes="No ATT&CK IDs. Minute-by-minute timeline of workflow runs, secret theft and OIDC abuse; behavior is the main content.",
  notes="Network IoCs on one line separated by middle dots. Each malicious file has two SHA-256 values (with and without trailing newline) plus a short git blob ID. Commit-author email addresses are replaced by '[email protected]' in the page HTML (Cloudflare email protection), so they cannot be extracted from the page. Short (8-character) commit IDs, branch names, account names and log markers are out of scope for v1.")
A("894599149a", "MIOU (malicious GitHub repositories and fake MCP servers)", True,
  iocs=[("api.failproxy[.]space","domain","delivery C2"),
        ("api.nailproxy[.]space","domain","delivery C2"),
        ("failproxy.space","domain","delivery domain (parent of api.failproxy.space; listed in the block advice)"),
        ("nailproxy.space","domain","first-wave delivery domain (parent of api.nailproxy.space)"),
        ("62.60.226[.]113","ipv4","exfiltration server, port 6673 (tagged StealC C2 on ThreatFox)"),
        ("spellmarketplace[.]club","domain","exfiltration fallback, port 443"),
        ("shaftgaft[.]click","domain","earlier C2 (registered 2026-01-07)"),
        ("707e89148589beeb0d1602cc080ae609bc4203b0fd074e80bf8f23159588c0ee","sha256","stage 3 crypter (fake taskhostw.exe)"),
        ("0948a3b9bd381078b9564ce9b278a22b2df4b9b918940224d99b08e31164fe11","sha256","newest stage 3 (wuhelper.exe)"),
        ("5726b610b8df672e55f1368d32327b9c93fbe4734c3ded8307a4b4d3b927b9b1","sha256","earliest stage 3 (wmisvc.exe)"),
        ("1142fd358615adb1348e912566794ee60f98e00304d4390a9d188d65800fa608","sha256","earliest shaftgaft.click client (root1.exe)"),
        ("a403e84d0bd6e1d27608a81f42845aaa10191a813d689a7c96e83be50b5d695e","sha256","malicious repository ZIP"),
        ("886554e14f13abfb254ad8f1778c2c463413e8e16f0f95f26d0dad0aadfbf494","sha256","runtime archive corelib.pkg"),
        ("8844cc2e2b41c0058504aafaf3382b610d6fa43fab10491f92ba432bc4f30aba","sha256","clipper DLL build","first seen 2026-02-27"),
        ("6aa320a781cccdb2a7be19d67f929bacd9096ce2db958f72e6cc916ef403bd22","sha256","clipper DLL build","first seen 2026-05-03"),
        ("512487ba5b72d7e3ec02f84f19c2ae3516b9a62b5f6f5675587bd7d9dd94ae86","sha256","clipper DLL build","first seen 2026-06-11"),
        ("6c5e49c3870fd20e34aafd9354e4234c84ceb99786296e5c3f685e4e2742ff91","sha256","clipper DLL build","first seen 2026-06-29"),
        ("397f3ca8e8b3f8498e319e645eb8331478ed495f47ebb41d3d1faa9a5c30eec5","sha256","clipper DLL build","first seen 2026-08-10"),
        ("232936d9c26e1057571a4fa755bef7af1d0a143bd36126ee66b3f7e89ea4a6db","sha256","clipper DLL build","first seen 2026-08-21"),
        ("b6abbfece488080e23f5498ecf006ec02de9fa98b74ce3c385c53a0696ec0e0c","sha256","clipper DLL build","first seen 2026-09-15"),
        ("TL1417xeaNrvU6La3N5Vgpye1e47i4zHUv","tron_address","clipper destination wallet (received 27,170 USDT on 2026-11-18)"),
        ("0xcEBDCBA0a42B2dE9Be38c48d648471C672C007C1","eth_address","clipper destination wallet (received 28,866.21 DAI on 2026-11-18)")],
  excluded=[("104.21.0.1","Cloudflare address used as relay fallback with a delivery-domain SNI; shared infrastructure"),
            ("172.67.0.1","Cloudflare address used as relay fallback with a delivery-domain SNI; shared infrastructure"),
            ("590da1b680437579a4b18c1b59bbb69fd4ea6818cc28a5427ca81e525d959c80","HMAC signing key; looks like a SHA-256 hash"),
            ("590da1b680437579a4b18c1b59bbb69f","fragment of the HMAC key in a grep command; looks like an MD5 hash"),
            ("809c955d521ea87c42a528cc1868ead4","fragment of the byte-reversed HMAC key; looks like an MD5 hash"),
            ("08c959d525e18ac7245a82cc8186ae4d","fragment of the reversed HMAC key string; looks like an MD5 hash")],
  attack_ids="auto",
  ttp_notes="No ATT&CK IDs. Detailed delivery chain, crypter and clipper analysis, wallet tracing; behavioral markers (stager command line, mutex, registry key) in IoC tables.",
  notes="Several IoC tables by category. Network IoCs defanged; hashes in two places (Finding 7 table and IoC table refers back to it). An HMAC key and fragments of it look like SHA-256 and MD5 hashes. Malicious repository names (910 live, listed in a linked CSV) are out of scope for v1.")
A("0bc0d6cc25", "PolinRider malware (force-pushed into open-source repositories)", True,
  iocs=[("0x1eef0849eda15d87f64e51c73c8442cf3c8bcef3","eth_address","publishes the current C2 server address"),
        ("95.135.181.84","ipv4","C2 server","current, since 2026-11-12"),
        ("95.135.181.151","ipv4","C2 server","2026-10-16 to 2026-11-12"),
        ("103.179.143.219","ipv4","earlier C2 server","2026-10-14 to 2026-10-16"),
        ("23.27.13.72","ipv4","earlier C2 server","2026-10-14"),
        ("166.88.134.75","ipv4","earlier C2 server","2026-09-04 to 2026-09-12"),
        ("b02a81974810532fff8f76903e09b20431857bfaff00f2473421f4a4fb8162b5","sha256","api.js (AsyncAPI and CircuitVerse)"),
        ("41a69ba3946396d2d1c15f2e43be705f0793e8773dee0f3dda89a541d31c00d9","sha256","api.js (Open Food Facts, ES module variant)"),
        ("3ae470cabb9412bf5f0e64e1f71b458e14eb10b19070845597d5b8230b27d552","sha256","fake font public/fonts/fa-solid.lkf"),
        ("0e2d8001ae47ec85b75295585ff982f2e8f65527","git_commit","malicious commit in asyncapi/generator"),
        ("a89182973f350b1500ab4bedb1faa5a3928fb810","git_commit","malicious commit in asyncapi/generator"),
        ("c3d3f36443c98c6ee8473a87deeb1e4ce8a81bee","git_commit","malicious commit in CircuitVerse/cv-frontend-vue"),
        ("05e3ffbbfcdf5ab9e8f31b9313e46bef3ae35d6a","git_commit","malicious commit in CircuitVerse/cv-frontend-vue"),
        ("a6569a93cf547382dfe69cd126c846f6af4e7df9","git_commit","malicious commit in openfoodfacts/openfoodfacts-explorer"),
        ("edb26d5a44e40a9e3266ee8a83a0b2902fd93b6d","git_commit","malicious commit in openfoodfacts/openfoodfacts-explorer"),
        ("91557f66b31c5ab0b5bb95895cb1d2717524b0b1","git_commit","malicious commit in openfoodfacts/openfoodfacts-explorer"),
        ("86016a03178a2314cdb0bfbbc14dc6db5d6efa6b","git_commit","malicious commit in openfoodfacts/openfoodfacts-explorer")],
  excluded=[("1rpc.io","legitimate Ethereum RPC service"),("eth.drpc.org","legitimate Ethereum RPC service"),
            ("ethereum-rpc.publicnode.com","legitimate Ethereum RPC service"),("eth-mainnet.public.blastapi.io","legitimate Ethereum RPC service"),
            ("eth.blockscout.com","legitimate blockchain explorer API")],
  attack_ids="auto",
  ttp_notes="No ATT&CK IDs. Timeline of C2 changes driven by blockchain posts; build markers, HTTP headers and file names listed as indicators.",
  notes="Network IoCs NOT defanged. Each IP has a time window, in a timeline table and in the IoC table. Git commit IDs are 40-hex strings that look exactly like SHA-1 hashes (labeled as type git_commit). Eight more CircuitVerse commits are mentioned but not listed.")
A("b43e7e514b", "WFX Phantom (GitHub Actions secret stealer)", True,
  iocs=[("194.150.166[.]244","ipv4","collection server, port 8080, path /exfil","from 2026-11-10"),
        ("18.143.168[.]96","ipv4","collection server, port 8080, path /exfil","from 2026-11-10"),
        ("153.75.82[.]159","ipv4","third collection server, port 8080, path /exfil","from 2026-11-12"),
        ("45.61.182[.]54","ipv4","October precursor collection server, ports 8080 and 8081, path /exfil","October 2026"),
        ("193.32.204[.]199","ipv4","GhostAction (October wave) collection server, still receiving data from leftover workflows","October 2026"),
        ("b42d70a7aab9140ca19e8249","callback_token","sent with each upload as t="),
        ("15f44heehnax8jdf41yx","callback_token","sent with each upload as t="),
        ("-1004340163187","telegram_chat_id","exfiltration chat"),
        ("8708988906","telegram_bot_id","exfiltration bot"),("9196217635","telegram_bot_id","exfiltration bot"),
        ("9180059428","telegram_bot_id","exfiltration bot"),("8902935164","telegram_bot_id","exfiltration bot"),
        ("8876515636","telegram_bot_id","exfiltration bot"),
        ("ee6e5addfe591923fc385553cb66cf0d25634a6b","git_blob","docs/wfx-audit.md in the malicious pull request"),
        ("89695abb392d5cfd4972672961e644bb46baa98aa1ed7173c2a2816c762735cf","sha256","one copy of the stealer script (from a public analysis)"),
        ("digitalelvis/neuronai-studio@3.14.3","package","Packagist release carrying the stealer",None,"digitalelvis/neuronai-studio | Packagist | 3.14.3"),
        ("github.com/onuragtas/docker-env@v1.0.278","package","Go module version with the stealer in a workflow file",None,"v1.0.278"),
        ("github.com/onuragtas/docker-env@v1.0.280","package","Go module version with the stealer in a workflow file",None,"v1.0.280"),
        ("github.com/onuragtas/docker-env@v1.0.282","package","Go module version with the stealer in a workflow file",None,"v1.0.282"),
        ("github.com/vkuznet/gocurl@v0.0.0-20261111095532-8d5aad0cb0da","package","Go module pseudo-version with the stealer in a workflow file",None,"v0.0.0-20261111095532-8d5aad0cb0da")],
  excluded=[("api.telegram.org","legitimate Telegram API; the attacker's bot and chat IDs are the indicators"),
            ("127.0.0.1","loopback address set as a dead-end callback")],
  attack_ids="auto",
  ttp_notes="No ATT&CK IDs. Variants table (delivery method, date, exfil channel), affected repositories and packages, and a long list of behavioral markers (commit messages, branch patterns, script variables, cloud persistence).",
  notes="Partly defanged IPs written with port and path (194.150.166[.]244:8080/exfil). Telegram bot and chat IDs, callback tokens and a git blob ID are non-standard indicators. Branch-name patterns, commit messages and script markers are out of scope for v1.")
