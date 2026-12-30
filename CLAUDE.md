# Cyber Training Academy — CTF Platform

## Project Overview
A beginner-focused Capture The Flag (CTF) web platform built for the **Cyber CTF Club**. The platform runs as a single Flask app serving progressive challenges that teach real cybersecurity skills.

Challenge scenarios use fictional organisations only — `contoso.com` for the corporate domain and `plant.local` for the internal network. Do not introduce a real organisation's name or domain into challenge content, documents or commit messages. Students submit flags and accumulate points through a session-based scoreboard.

**Live repo:** https://github.com/TomRenzulli/CTF_GAMES  
**Handle:** Wooskii / @TomRenzulli

---

## Stack
- **Backend:** Python 3.11 / Flask 3.0.3
- **Database:** SQLite (ephemeral, `/tmp/users.db` — seeded at startup for challenge 19)
- **Container:** Docker (python:3.11-slim), orchestrated with docker-compose
- **Production:** Linode Nanode (Newark NJ) → nginx reverse proxy → Flask on `127.0.0.1:9300`
- **TLS:** Let's Encrypt via certbot --nginx
- **DNS:** Cloudflare (A record → Linode IP)

---

## Project Structure
```
BERACTF/
├── app.py                    # Main Flask app — all routes, templates, challenge logic
├── requirements.txt          # flask==3.0.3
├── Dockerfile
├── docker-compose.yml
├── .dockerignore
├── CLAUDE.md                 # This file
├── static/                   # Self-hosted JetBrains Mono (woff2) + fonts.css + OFL.txt
├── docs/                     # Help material shown on the /docs tab — drop files in here
├── theme_ctfs/               # Self-contained HTML theme CTFs for the /theme-ctfs tab (one file per CTF; 7 so far)
├── docs_src/                 # HTML+CSS sources for the quick-reference PDFs (regenerate, don't re-author)
│   ├── Beginner's Guide to Cyber & CTFs.pdf
│   ├── CTF_VM_Setup_Guide.pdf
│   ├── Think_Like_a_Hacker_CTF.pdf
│   └── What_is_a_CTF.pdf
└── challenge_files/
    ├── generate.py           # Generates all static challenge files at Docker build time
    ├── pcapgen.py            # Dependency-free pcap writer (no scapy) used by generate.py
    ├── signal.txt            # Challenge 2 — hex-encoded flag
    ├── binary_message.txt    # Challenge 3 — binary-encoded flag
    ├── mystery.bin           # Challenge 6 — strings challenge
    ├── definitely_a_text_file.txt  # Challenge 7 — ZIP disguised as .txt
    ├── training_badge.png    # Challenge 14 — PNG with tEXt metadata chunk
    └── report.pdf            # Challenge 15 — JPEG disguised as .pdf
```

---

## Tracks
Challenges are grouped into tracks (`module` on each challenge; `MODULES` defines them).
`/` is the track picker, `/module/<slug>` is a track's challenge grid.

| Track | Challenges | Points | Focus |
|-------|-----------:|-------:|-------|
| 🎓 CTF Foundations | 20 | 2575 | Encoding, recon, file analysis, crypto, web, auth and injection. Builds the vocabulary every other track assumes. |
| 🌐 Network Traffic Analysis | 4 | 675 | Read real packet captures in Wireshark: harvest cleartext credentials, reassemble TCP streams, decode DNS exfiltration, read a port scan. |
| 📊 Log Analysis & Detection | 4 | 675 | The blue-team track. Find the one success in a brute force, the 200 among the 404s, impossible travel, and evidence an attacker tried to destroy. |
| 📧 Phishing & Email Forensics | 4 | 675 | Triage real .eml files: trace Received hops to the true origin, read SPF/DKIM/DMARC, unmask deceptive links, decode attachments safely. |
| 🏭 OT / ICS Fundamentals | 4 | 950 | Industrial control systems: read a Modbus/TCP poll loop, watch an unauthenticated coil write open a breaker, recover credentials from cleartext Telnet, and rank an OT change against the SRP triad. Restored from `c23bfad` on 2026-12-20. |
| 🔗 API Security | 6 | 750 | Where most of the attack surface actually is: BOLA on a secondary identifier, a live route the spec never mentioned, mass assignment, a response wider than the screen, a rate limit counting addresses instead of accounts, and what a request signature does not cover. Built 2026-12-29 alongside the Undocumented theme CTF. Data inline. |
| 🧩 Steganography & Hidden Data | 6 | 1000 | Finding what a file is not showing you: zero-width characters, letter case, an acrostic, image and audio LSB, and data appended past the end marker. Built 2026-12-20 to cover the technique six theme-CTF rooms rely on. |
| 🔌 Networking 101 | 6 | 600 | Fundamentals the other tracks assume: subnet/broadcast math, CIDR host counts, public vs private (RFC 1918), well-known ports, routing tables, DNS resolution order. All data is inline — no downloads. |
| 🔧 Troubleshooting 101 | 6 | 775 | Diagnose a fault from real command output: dead link (NO-CARRIER), DNS vs connectivity, wrong subnet mask, missing default route, duplicate IP, firewall silently dropping a traceroute. Data inline. |
| 📡 Protocols & Ports | 5 | 525 | What moves the data: OSI layers, the TCP three-way handshake, TCP vs UDP vs ICMP, the DHCP (DORA) lease, and naming a protocol from its well-known port. Data inline. |
| 🧭 Routing & Delivery | 4 | 550 | How a packet picks its path: static vs learned routes, longest-prefix match, breaking a tie by metric, and hop count from TTL. Picks up where the default gateway leaves off. Data inline. |
| 🐧 Linux Essentials | 6 | 650 | Live on the CLI: rwx→octal and the SUID bit, a runaway process in `ps`, `grep -c`, an `awk` field, and `ss` port→PID. Data inline. |
| 🪟 Windows & Active Directory | 5 | 575 | Security event IDs and logon types in Event Viewer, Run-key persistence in the Registry, a GPO password setting, and Domain Admins membership. Data inline. |
| 🔐 Security Fundamentals | 7 | 775 | The core concepts: CIA triad, authn vs authz, symmetric vs asymmetric, the TLS handshake, hashing (and why it isn't encryption), and IDS vs IPS. Data inline. |

## The Challenge Ladder
Generated from the `CHALLENGES` list in `app.py` — regenerate rather than hand-editing.
Counts are derived at runtime (`TOTAL_CHALLENGES`, `CATEGORY_ORDER`), so this table is documentation, not configuration.

### 🎓 CTF Foundations
| # | Title | Category | Skill taught | Pts |
|---|-------|----------|--------------|-----|
|1|Base64 Basics|Encoding|Decoding Base64|50|
|2|Hex Signals|Encoding|Decoding hexadecimal|50|
|3|Binary Message|Encoding|Reading binary / ASCII|50|
|4|View Source|Recon|Reading HTML page source|75|
|5|HTTP Headers|Recon|Inspecting HTTP response headers|75|
|6|Strings Search|File Analysis|Using the `strings` command|100|
|7|Wrong Extension|File Analysis|Using the `file` command / magic bytes|100|
|8|ROT13|Crypto|ROT13 / Caesar cipher|100|
|9|Caesar Brute Force|Crypto|Brute-forcing Caesar cipher (26 shifts)|125|
|10|Cookie Monster|Web|Reading and editing browser cookies|125|
|11|URL Parameters|Web|Manipulating URL query parameters|125|
|12|robots.txt|Recon|Checking robots.txt for hidden paths|150|
|13|Directory Guessing|Recon|Discovering hidden endpoints by guessing|150|
|14|Image Metadata|Forensics|Extracting EXIF / metadata from images|150|
|15|Magic Bytes|Forensics|Identifying files by magic bytes / file header|150|
|16|Default Credentials|Auth|Testing default / common credentials|175|
|17|Weak Token|Auth|Predicting / forging weak session tokens|175|
|18|Command Injection|Injection|Basic OS command injection via shell metacharacters|200|
|19|SQL Injection|Injection|Classic SQL injection (OR 1=1)|200|
|20|Final Boss: Chain It|Chain|Multi-step: recon → decode → submit|250|

### 🌐 Network Traffic Analysis
| # | Title | Category | Skill taught | Pts |
|---|-------|----------|--------------|-----|
|21|Cleartext Credentials|Traffic Analysis|Finding credentials in unencrypted traffic|150|
|22|Stream Reassembly|Traffic Analysis|Reassembling data split across TCP segments|150|
|23|DNS Exfiltration|Exfiltration|Spotting and decoding data smuggled through DNS|200|
|24|Scan Signatures|Network Recon|Recognising a port scan and what the attacker found|175|

### 📊 Log Analysis & Detection
| # | Title | Category | Skill taught | Pts |
|---|-------|----------|--------------|-----|
|25|Brute Force in the Logs|Authentication Logs|Finding the successful login inside a brute-force attack|150|
|26|Reading Status Codes|Web Logs|Finding the request that worked in a web access log|150|
|27|Impossible Travel|Authentication Logs|Detecting account compromise from session geography|175|
|28|The Log That Remembers|Anti-Forensics|Recovering evidence an attacker tried to destroy|200|

### 📧 Phishing & Email Forensics
| # | Title | Category | Skill taught | Pts |
|---|-------|----------|--------------|-----|
|29|Following the Hops|Email Headers|Tracing an email's true origin through Received headers|150|
|30|When Everything Fails|Email Headers|Reading SPF, DKIM and DMARC results|175|
|31|Hover Before You Click|Social Engineering|Separating link text from link destination|150|
|32|Decoding the Attachment|Malware Delivery|Extracting and decoding a MIME attachment safely|200|

### 🔌 Networking 101
| # | Title | Category | Skill taught | Pts |
|---|-------|----------|--------------|-----|
|33|Subnet & Broadcast|Addressing|Network vs broadcast address of a subnet|75|
|34|CIDR Host Math|Addressing|Counting usable hosts in a CIDR block|100|
|35|Public vs Private|Addressing|Recognising RFC 1918 private ranges|100|
|36|Know Your Ports|Protocols|Mapping listening ports to well-known services|100|
|37|Follow the Route|Routing|Identifying the default gateway from a routing table|100|
|38|Name to Number|DNS|Tracing how a hostname resolves to an IP|125|

### 🔧 Troubleshooting 101
| # | Title | Category | Skill taught | Pts |
|---|-------|----------|--------------|-----|
|39|No Carrier|Physical Layer|Recognising a Layer 1 link failure|100|
|40|It Pings by IP but Not by Name|DNS|Isolating DNS failure from connectivity failure|125|
|41|Wrong Mask|Addressing|Spotting a subnet-mask misconfiguration|125|
|42|The Road Ends Here|Routing|Diagnosing a missing default route|150|
|43|Two Hosts, One Address|Addressing|Identifying an IP address conflict|125|
|44|Blocked at the Border|Firewall|Reading a traceroute that stalls at a filter|150|

### 📡 Protocols & Ports
| # | Title | Category | Skill taught | Pts |
|---|-------|----------|--------------|-----|
|45|Layer by Layer|OSI Model|Placing a network event on the correct OSI layer|100|
|46|The Three-Way Handshake|Transport|Reading the TCP SYN / SYN-ACK / ACK handshake|100|
|47|Connect or Fire-and-Forget|Transport|Telling TCP, UDP and ICMP apart by behaviour|100|
|48|The DHCP Lease|Addressing|Reading a DHCP (DORA) lease exchange|125|
|49|Name the Protocol|Protocols|Identifying a protocol from its well-known port|100|

### 🧭 Routing & Delivery
| # | Title | Category | Skill taught | Pts |
|---|-------|----------|--------------|-----|
|50|Static or Learned|Routing|Telling static routes from dynamically learned ones|125|
|51|Longest Prefix Wins|Routing|Applying longest-prefix-match route selection|150|
|52|Lowest Metric Wins|Routing|Breaking a route tie by metric (after admin distance)|125|
|53|Counting the Hops|Delivery|Computing hop count from TTL decrement|150|

### 🐧 Linux Essentials
| # | Title | Category | Skill taught | Pts |
|---|-------|----------|--------------|-----|
|54|Reading Permissions|Permissions|Converting rwx bits to an octal mode|100|
|55|The Set-User-ID Bit|Permissions|Spotting a SUID binary in a listing|125|
|56|The Runaway Process|Processes|Finding the top-CPU process in `ps`|100|
|57|Count the Matches|Text Tools|Counting matching lines with `grep -c`|100|
|58|The Right Column|Text Tools|Extracting a field with `awk`|125|
|59|Who's Listening|Networking CLI|Mapping a listening socket to its PID with `ss`|100|

### 🪟 Windows & Active Directory
| # | Title | Category | Skill taught | Pts |
|---|-------|----------|--------------|-----|
|60|Read the Event|Event Viewer|Recognising the failed-logon event ID (4625)|100|
|61|The Logon Type|Event Viewer|Reading the Logon Type (RDP = 10)|125|
|62|Autorun in the Registry|Registry|Finding Run-key persistence|125|
|63|Password Policy|Group Policy|Reading an enforced GPO setting|100|
|64|Who's in Domain Admins|Active Directory|Reading privileged-group membership|125|

### 🔐 Security Fundamentals
| # | Title | Category | Skill taught | Pts |
|---|-------|----------|--------------|-----|
|65|The CIA Triad|Concepts|Classifying an incident against C/I/A|100|
|66|Who Are You vs What You Can Do|Concepts|Authentication vs authorization|100|
|67|One Key or Two|Crypto|Symmetric vs asymmetric|100|
|68|The TLS Handshake|Crypto|Which step proves server identity|125|
|69|Name That Hash|Hashing|Identifying a hash by digest length|125|
|70|Hashing Isn't Encryption|Concepts|Hashing is one-way, unlike encryption|100|
|71|Detect or Block|Network Defense|IDS (alert) vs IPS (inline block)|125|

### 🏭 OT / ICS Fundamentals
Artifact-based, not inline — these four download files from `/files/`.
| # | Title | Category | Skill taught | Pts |
|---|-------|----------|--------------|-----|
|72|Reading Modbus|Industrial Protocols|Interpreting Modbus/TCP traffic|200|
|73|The Coil That Opened a Breaker|Industrial Protocols|Recognising an unauthenticated control-write attack|250|
|74|Telnet to a PLC|OT Access|Recovering credentials from legacy cleartext protocols|225|
|75|Safety Outranks Uptime|OT Risk|Applying the SRP triad to an OT change decision|275|

### 🧩 Steganography & Hidden Data
76-78 carry their payload inline; 79-81 download artifacts from `/files/`.
| # | Title | Category | Skill taught | Pts |
|---|-------|----------|--------------|-----|
|76|The Note That Reads Like Nothing|Text Stego|Recovering a payload from zero-width characters|150|
|77|The Press Sheet|Text Stego|Reading a payload carried in letter case|175|
|78|Read It Downwards|Text Stego|Spotting an acrostic / null cipher|125|
|79|One Frame, Twenty Minutes|Image Stego|Extracting an LSB payload from an image|200|
|80|Louder Than It Should Be|Audio Stego|Extracting an LSB payload from 16-bit PCM audio|225|
|81|Past the End Marker|File Structure|Finding data appended beyond a file's end marker|125|

**Per-file hazards — do not "tidy" these.** Topics 76-78 carry their payload in
formatting, so any cleanup destroys them:

- **76** holds a 64-character run of `U+200B`/`U+200C` inside its `block-code` span.
  It is written with explicit `\u200b`/`\u200c` escapes **so it stays visible in the
  source** — keep it that way. Do not paste literal invisible characters in, and do not
  let an editor strip non-printing code points.
- **77**'s carrier is bit-encoded in the **case of its letters**. Never run a formatter,
  spellchecker or sentence-case fixer over that string; the "typos" are the message.
- **78** is an acrostic down the first letter of seven lines. Do not reflow, re-wrap or
  reorder them.
- **79-81**'s artifacts are rebuilt by `generate.py`; the payloads are NUL-terminated,
  and 79 depends on PNG filter type 0 on every row.

### 🔗 API Security
All six carry their evidence inline — no artifacts, no `/files/` downloads.
| # | Title | Category | Skill taught | Pts |
|---|-------|----------|--------------|-----|
|82|Whose Object Is It|Object Authorization|Spotting broken object-level authorization (BOLA)|100|
|83|The Route Nobody Documented|API Inventory|Diffing a published spec against the live route table|100|
|84|Fields You Did Not Send|Mass Assignment|Recognising mass assignment in an update handler|125|
|85|More Than the Screen Shows|Data Exposure|Finding sensitive fields a client filters but the API returns|125|
|86|Counting the Tries|Rate Limiting|Reading a distributed brute force past a per-address rate limit|150|
|87|Signed, Not Sealed|API Authentication|Finding what a request signature does not cover|150|

The evidence here is **deliberately not the same data** as the corresponding rooms in the
Undocumented theme CTF (different account, route, field, log and request ids), so a
student who has played that CTF still has to do the work. Keep it that way if you edit
either side. 87's four signatures are **real HMAC-SHA256 values** over
`METHOD\npath\nx-ts` with a fixed secret — a student can reproduce them with `openssl`,
and the puzzle depends on two of them being identical, so do not hand-edit a signature,
a path or a timestamp in that story.

---

## Inline-data tracks (networking, troubleshooting, protocols, routing, linux, windows, security, api)
Eight tracks follow this pattern (slugs `networking`, `troubleshooting`, `protocols`,
`routing`, `linux`, `windows`, `security`, `api`). Unlike the packet/log/email tracks, these
carry **no artifacts**: the data a student needs (`ip route`, `ss -tlnp`, a DHCP log, an
`ls -l`, a Windows event, a GPO dump, a hash, a routing table) is pasted into each
challenge `story` inside a `<code class='block-code'>` block — so there are no
`generate.py` files, no `/files/` downloads, and no routes for them. `.block-code` was given
`white-space: pre-wrap` so these multi-line dumps render; it was previously only
ever used for single-line snippets.

**Flags are computed/extracted values, never descriptive phrases, and every story
states an explicit `Flag format:` with placeholders** (e.g. `FLAG{bcast_a_b_c_d}`,
`FLAG{bad_prefix_NN}`). This is deliberate: a descriptive flag like
`FLAG{wrong_subnet_mask}` would either be unguessable or have to be printed on the
page (a giveaway). An extracted value (`FLAG{bad_prefix_16}`) is recoverable from
the evidence and proves the student actually diagnosed it. When adding challenges
here, keep that rule — the required value must appear in the inline evidence, and
the flag text must **not** appear in the story body (only the format placeholder).

---

## Flag Values
Flags live in the `"flag"` field of each entry in the `CHALLENGES` list in `app.py` (challenge 18's flag is also written by the `Dockerfile`). They are deliberately not repeated here — keep answer keys out of docs.

---

## Key App Behavior

### Phishing-awareness splash (`/welcome`)
`GET /` redirects to `/welcome` until `session["warned"]` is set. The splash is a
funny-but-serious warning about not trusting URLs — the site's own domain
(`shouldiclickthislink.com`) is the teaching example — plus a verify-before-you-click
checklist and a note that the range is deliberately vulnerable.

- Entry is a **form POST button**, not a link, on purpose: the page should not end by
  rewarding a click. `POST /welcome` sets the session flag and redirects to `/`.
- **Only `/` is gated.** Challenge endpoints (`/header-challenge`, `/robots.txt`,
  `/backup`, `/ping-tool`, …) must stay reachable without the splash, or challenge 5
  (`curl -I /header-challenge`) and the other direct-URL challenges break.
- Session-scoped, so it shows once per browser session (same lifetime as the score).

### Documents tab (`/docs`)
`/docs` lists every file in the repo's `docs/` directory (`DOCS_DIR`); `/docs/<filename>`
serves it via `send_from_directory`. Titles are derived from the filename (underscores and
hyphens become spaces). **To add help material, commit a file into `docs/` and redeploy** —
no code change needed. The nav link appears in all four page headers.

### Links tab (`/links`)
A nav tab sitting **between Documents and Theme CTFs**. `/links` renders `LINKS_PAGE`
from the `LINKS` registry (a list of dicts: `title`, `url`, optional `description`,
optional `category`). `grouped_links()` buckets entries by `category` (uncategorised →
`DEFAULT_LINK_CATEGORY`, `"Resources"`), ordering categories by `LINK_CATEGORY_ORDER`
first and then first-appearance. The route hides the category heading when there's a
single, default-category group (so a flat list renders cleanly). Links open in a new
tab with `rel="noopener noreferrer"`. **To add a link: append a dict to `LINKS`** — no
template or route change. The registry ships empty (the page shows a "No links yet."
empty state) until links are provided.

(The **Learning Games tab** — `/games`, the `LEARNING_GAMES` registry, `GAMES_PAGE`, the
`games/` directory and the KEYMASTER/DOCKPUNCH games — was **removed on 2026-12-06** at
the user's request and replaced by this Links tab. Recover any of it from git history if
it's ever wanted back.)

### Two kinds of track: study guides vs the CTF track (reworked 2026-12-13)
`MODULES` entries carry an optional `"kind": "ctf"`. **Only `foundations` has it.**
Everything else is a **study guide**: the same material, re-ordered to read as a
reference chapter, with an *ungraded* self-check instead of a scored flag.

- `CTF_MODULES` / `GUIDE_MODULES`, `CTF_SLUGS` / `GUIDE_SLUGS` and `is_guide(challenge)`
  derive from that one key. `CTF_CHALLENGES` (20, 2,575 pts) and `GUIDE_TOPICS` (67)
  split `CHALLENGES`.
- **Scoring is CTF-only.** `TOTAL_POINTS` and `TOTAL_CHALLENGES` count the CTF track
  alone, and `get_score()` sums only `CTF_CHALLENGES`, so guide topics cannot inflate
  the header chip or the progress bar. `topics_reviewed()` counts guide topics done.
  The header chip reads `Guides read: n/67 | CTF: n/2575 pts`.
- **`/` is the study-guide library** (nav label **Study Guides**), listing
  `GUIDE_MODULES` only, grouped by the sections that still have a guide in them.
  Track cards show topics reviewed, never points.
- **`/challenge/<cid>` renders `GUIDE_PAGE` or `CHALLENGE_PAGE`** depending on
  `is_guide(c)`. Routes were deliberately **not** renamed — the URL still says
  `/challenge/`, the UI says Topic. Changing it would break bookmarks for no gain.
- `GUIDE_PAGE` is **built from `CHALLENGE_PAGE`'s head** (`CHALLENGE_PAGE.split(_MAIN)`)
  so both pages share one stylesheet. **Edit the shared CSS in `CHALLENGE_PAGE` only.**
  Its order is: concept (`notes`, open) → worked example (`story`) → working it through
  (`hints`) → ungraded check → further reading.
- **On a guide topic the `FLAG{}` wrapper is optional** — the route accepts a bare
  answer via `flag_inner()`. The CTF track still demands the exact format.
- "Show the answer" appears on a guide topic **only after an attempt**, never before,
  which is the whole point of keeping the self-check. If you edit `GUIDE_PAGE`, do not
  put `{{ c.flag }}` anywhere outside that block — an earlier draft did and printed
  every answer on every page.
- **CTF Foundations now lives on `/theme-ctfs`**, as a registry entry with `"url"` and
  `"same_tab"` instead of `"file"`. It is *not* a standalone HTML export and cannot be:
  challenges 18 and 19 are real server-side injection flaws that need live routes.
  `/theme-ctfs/<slug>` redirects a file-less entry to its `url`.

### Theme CTFs tab (`/theme-ctfs`)
A nav tab sitting **between Links and Instructor**. `/theme-ctfs` renders
`THEME_CTFS_PAGE` from the `THEME_CTFS` registry (dicts: `slug`, `title`, `tagline`,
`blurb`, `file`); `/theme-ctfs/<slug>` serves that CTF's self-contained HTML from the
repo's `theme_ctfs/` directory (`THEME_CTFS_DIR`) via `send_from_directory`, 404ing on
an unknown slug. **To add a theme CTF: drop its HTML in `theme_ctfs/` and append a dict
to `THEME_CTFS`** — no template or route change. These are standalone, story-driven
CTFs that grade their own flags **client-side (SHA-256)** with progress in `localStorage`;
they are independent of the main `CHALLENGES`/scoring and the signed session cookie.

First theme CTF is **Protocol: Alpha Fox Zero** (`theme_ctfs/alpha-fox-zero.html`) — a
9-room spy-thriller escape room (`AFZ{...}` flags, 1,650 pts) covering crypto, network
forensics, OSINT, stego, cracking, OPSEC and signals. The source arrived with a Google
Fonts `<link>`; it was **removed** so the page honours the no-third-party-fonts policy —
the CSS falls back to Impact / `system-ui` / `monospace`. **Do not reintroduce a remote
font.** The DNS-log challenge data legitimately contains strings like `fonts.gstatic.com`
as puzzle decoys — that's page *content*, not a network request; leave it. The stego
room hides a 168-char zero-width-Unicode payload in the "note from M."; preserve those
`U+200B`/`U+200C` characters exactly when editing the file. **The organizer answer key
(`SOLUTIONS.md`) is deliberately NOT in the repo** — it's marked "do not distribute to
players"; keep it out.

Second theme CTF is **Night Ledger** (`theme_ctfs/night-ledger.html`) — a 9-box
incident-response night at a private bank (`NL{...}` flags, 1,750 pts) covering log
triage, a leaked portal, hashes, steganography, reversing, exfil forensics and OPSEC,
against a 90-minute clock. Boxes: `lobby`/`chatter`/`portal`/`hash`/`still`/`rev`/
`exfil`/`badges`/`final`. Fully self-contained: flags graded client-side (`.trim()
.toLowerCase()` → SHA-256 vs the embedded `D.hashes`), progress in `localStorage` key
`nl-state`. The `still` box embeds a 360×220 PNG as an inline base64 blob (~87 KB) —
**don't reflow or line-wrap it**. The bait string `NL{nice_try_analyst}` deliberately
trips an in-page "silent alarm"; it's a decoy, not a real flag. Google Fonts `<link>`s
were stripped here too (system-font fallback); do not reintroduce a remote font.

Third theme CTF is **Protocol: Carrier Wave** (`theme_ctfs/carrier-wave.html`) — a
doomsday-signal thriller in 9 sites (`CW{...}` flags, 1,800 pts) against a 2-hour clock:
a philanthropist's free SIM cards all play a tone at midnight, and each site is a link in
the broadcast chain you take off the air. Sites: `tailor`/`simcard`/`uplink`/`roster`/
`keycard`/`invite`/`implant`/`summit`/`killswitch`, covering hex, Base32, DNS tunnelling,
Vigenère known-plaintext, unsalted-SHA-256 cracking, zero-width-Unicode stego,
repeating-key XOR reversing, impossible-travel timeline analysis and a chained final.
Same engine as the others: flags graded client-side against the embedded `D.hashes`
(`.trim().toLowerCase()` → SHA-256), progress in `localStorage` key `cw-state`,
system fonts only. The `invite` site hides a 256-character zero-width payload
(`U+200B`/`U+200C`) inside the invitation — **preserve those characters exactly when
editing the file** (they are stored as `\u200b`/`\u200c` escapes in the embedded JSON).
`CW{nice_try_operator}` in the resolver log's `honeypot.plant.local` TXT record is a
deliberate decoy, not a flag. The puzzle data was machine-generated and every flag was
verified solvable from the page's own evidence; the answer key is **not** in the repo.
Challenge content is fictional and uses `contoso.com` / `plant.local` only.

Fourth theme CTF is **Brass Mask** (`theme_ctfs/brass-mask.html`) — a crate-digging
mystery in 9 comic panels (`DOOM{...}` flags, 1,900 pts, no clock): an estate sale turns up
the records and lost four-track tape of a masked MC who answered to six names and signed
none; each panel names him a little further. Panels: `crate`/`aliases`/`allcaps`/`runout`/
`fourtrack`/`sampleflip`/`bootleg`/`ghostwriter`/`unmask`, covering Base64, exact-anagram
matching, capitalisation-as-bitstream stego, base36, WAV LSB audio forensics,
tempo-and-key correlation (33⅓ spun at 45), EAN-13 check digits, acrostic stylometry
and a chained final. Same engine as the others: client-side SHA-256 grading against the
embedded `D.hashes`, progress in `localStorage` key `bm-state`, system fonts only.

**On the theme.** It is an original story in the masked-MC tradition, deliberately built to
carry no third-party IP: invented artist, aliases, labels, records and sellers, and every
line of verse written for this exercise. **Do not add** the name MF DOOM (or Madvillain,
Viktor Vaughn, King Geedorah, Metal Fingers), the Gladiator-derived mask, any real lyric,
or any real album art — the homage lives in the wordplay mechanics, which are not
ownable. `DOOM{}` is the flag prefix only; the CTF's name is Brass Mask. If the site ever
goes public or commercial, change that prefix first.

The `allcaps` panel carries its payload in the **case of the letters** — do not run a
formatter, spellchecker or sentence-case fixer over that string, and do not "fix" the
typing. The `fourtrack` panel embeds a ~31 KB base64 WAV with the payload in the LSBs of
its 16-bit samples; **don't reflow or re-encode it**. `DOOM{side_a_take_one}` on the
cassette label is a deliberate decoy, not a flag. Puzzle data was machine-generated, then
re-solved independently (9/9), with answer uniqueness checked explicitly: one exact
anagram, one BPM-and-key match, one failing check digit, one unsigned verse. Answer key is
**not** in the repo.

Fifth theme CTF is **Krampus Protocol** (`theme_ctfs/krampus-protocol.html`) — an
OT/ICS incident across 9 stations (`COAL{...}` flags, 1,850 pts, 2.5-hour clock): the
workshop is a plant with kilns, pressure vessels, light curtains and a sleigh bay, and
Krampus has spent eleven weeks switching its protections off. Stations: `intake`/`alarms`/
`setpoint`/`historian`/`firmware`/`ladder`/`network`/`sleigh`/`krampus`, covering Modbus
holding registers decoded to ASCII, alarm-suppression triage, Safety/Reliability/
Performance classification of management-of-change records, historian replay detection,
firmware hash vs vendor manifest, control-logic review of a latched override, Purdue-level
egress and XOR-checksum tampering, with a chained final. Same engine as the others:
client-side SHA-256 grading against `D.hashes`, progress in `localStorage` key `kp-state`,
system fonts only.

**On the theme.** Santa Claus, Saint Nicholas, Krampus, elves, the naughty/nice list and
the eight reindeer of the 1823 poem *A Visit from St. Nicholas* are all public domain.
**Do not add** Rudolph (Montgomery Ward 1939, still enforced), the Grinch, Frosty or Elf
on the Shelf — those are live IP, and the first is the easy mistake to make. Nothing in
the page is a real character, song or film.

**Per-file hazards.** The `intake` register table and its decoded message must stay in
step: the registers *are* the message, two ASCII bytes to a 16-bit word, so changing the
prose means regenerating the table. The `historian` answer is a block of twelve samples
repeated **byte for byte** from the hour above it — reformatting, rounding or re-rendering
those numbers destroys the puzzle. Every `sleigh` sentence carries an XOR checksum over
the text between `$` and `*`; **edit any sentence and all 24 checksums must be
recomputed**, and exactly one must then still be wrong. The sealed finale is XOR against a
SHA-256 keystream keyed on the `setpoint`, `ladder` and `sleigh` answers joined with
slashes, in that order, lowercase — so changing any of those three means regenerating
`D.krampus.sealed` (the key itself is in the organizer key, not here).
`COAL{happy_holidays_operator}`, planted in an operator comment in the alarm log, is a
deliberate decoy — the grader calls it out by name.

Puzzle data was machine-generated, then re-solved by an independent script (9/9) with
**answer uniqueness asserted, not assumed**: 1 of 3 disabled alarms never re-enabled, a
single Safety-vertex change that is also the only self-approved one, exactly 1 repeated
12-sample window across 8 tags, 1 hash mismatch against 1 unlisted-version distractor,
1 latched override against 3 timer-bounded ones, 1 Level-1 device egressing of 5, and 1
failing checksum of 24. The page's own JS was then run under node to confirm it grades all
nine and rejects 7 near-miss decoys. Answer key is **not** in the repo.

**Guessability, honestly.** Seven of the nine answers are items visible in the evidence (a
tag, an asset id, a waypoint), so the work is deciding *which* — not finding a hidden
string. With client-side grading and no wrong-answer penalty, a determined player can
brute-force from the candidate list. That is the same accepted weakness the 2026-12-13
security audit recorded for the whole drop-in pattern; `historian` was widened from 4 tags
to 8 to blunt the worst case. Fine for honour-system club training, disqualifying for a
scored event.

Sixth theme CTF is **Krampus Bounty** (`theme_ctfs/krampus-bounty.html`) — a bug bounty
**triage** queue in 9 tickets (`BOUNTY{...}` flags, 1,900 pts, 2-hour SLA clock). Sequel to
Krampus Protocol: same adversary, other side of the desk. The player is the triager, and
the premise is that **the queue is the attack surface** — 41 reports, 36 of them noise, and
the one that matters is the one the policy correctly tells you to close. Tickets:
`queue`/`dupes`/`cvss`/`fabricated`/`idor`/`jwt`/`chain`/`leak`/`krampus`, covering scope
reading, duplicate triage by root cause, CVSS v3.1 recomputation, spotting a fabricated
PoC, IDOR from gateway logs, JWT verification, chaining two closed Lows into a critical,
and checking a revocation list. `localStorage` key `kb-state`.

**This file carries real crypto the others do not.** It adds **HMAC-SHA256** on top of the
shared pure-JS SHA-256 (standard ipad/opad construction, 64-byte block) plus base64url
encode/decode, so the `jwt` bench genuinely verifies a signature in the browser rather than
pretending to. `function hmac` is declared before `const cat` that it calls — fine, because
it is only ever invoked after evaluation, but **do not reorder those into a call at module
scope**. The five tokens were signed with Python `hmac` at generation time and the page's
own implementation was then checked against all five: it must accept exactly one and
reject the other four for four *different* reasons (alg none, bad signature, expired,
wrong audience). If a change makes two tokens pass, the puzzle is broken.

**Per-ticket hazards.** The `cvss` row claims are generated from the vectors by a real
v3.1 implementation, self-tested against three published reference vectors — **do not hand
edit a vector or a score**; regenerate, or the "one claim disagrees" property dies. In
`dupes` the globally earliest report (`BR-1026`) is deliberately *not* the answer: it is a
different root cause, and sorting by timestamp and taking the top row is the trap. In
`fabricated` the tell is a response timestamped before its own request, corroborated by a
Java CVE cited against a Python service — keep both tells, one alone is thin. `chain`
depends on the avatar fetcher memo saying redirects are followed; delete that clause and
the answer is unjustifiable. The seal is keyed on the `dupes`, `idor` and `leak` answers
joined with slashes, in that order, lowercase (key itself in the organizer key, not here).
`BOUNTY{triaged_as_informational}`, pasted into a report body, is a deliberate decoy — the
grader explains what it is.

Puzzle data was machine-generated, then re-solved by an independent script (9/9) with
uniqueness asserted: 1 report of 7 matching the out-of-scope table, a 5-of-6 duplicate
cluster whose earliest member is not the earliest row, 1 of 6 CVSS claims disagreeing with
its own vector, 1 self-contradicting transcript, 1 endpoint of 5 where a single token got
200 on >3 distinct ids, 1 token of 5 passing all four checks, 1 chaining pair, and 1
unrevoked key of 5. The page's own JS then graded 9/9 and rejected 9 near-miss decoys.
Answer key is **not** in the repo. Guessability caveat from Krampus Protocol applies here
too and more sharply: most answers are report IDs drawn from a visible list of five to
seven.

Seventh theme CTF is **Undocumented** (`theme_ctfs/undocumented.html`) — an authorised
pre-launch API assessment in 9 endpoints (`API{...}` flags, 1,900 pts, 2.5-hour change-freeze
clock). A courier platform's mobile app, partner integration and warehouse console are all
the same gateway, and nobody has compared the published specification to the live route
table in eleven months. Endpoints: `inventory`/`bola`/`auth`/`bfla`/`mass`/`rate`/`graphql`/
`cors`/`handover`, covering shadow-endpoint discovery by spec diff, BOLA on a secondary
identifier, HMAC request signing that omits the body (and therefore replays), function-level
authorization on a verb the policy forgot, mass assignment, a per-address rate limit defeated
by sixteen addresses, an unprotected GraphQL mutation behind a single gateway rule, and a
prefix-matched CORS allowlist reflected with credentials. Same engine as the others:
client-side SHA-256 grading against `D.hashes`, progress in `localStorage` key `ud-state`,
system fonts only. Visually it is the odd one out on purpose — mono throughout, HTTP-verb
colour coding, a 3×3 console of route cards whose status LED goes 401 → 200.

**It carries HMAC-SHA256**, the same ipad/opad construction as Krampus Bounty, because the
`auth` bench genuinely signs rather than pretending to. `function hmac` is again declared
before the `const cat` it calls — fine, since it is only invoked from an event handler;
**do not reorder those into a call at module scope.** The six captured signatures were
produced by Python `hmac` at generation time and the page's own implementation was checked
against all six: every one must verify, and exactly one signature must be carried by two
captures. If an edit makes a signature fail, the room's lesson inverts and the puzzle breaks.

**Per-endpoint hazards.** `inventory` is a diff of two tables: the spec and the route table
must stay in step, with exactly one live business route missing from the spec and exactly
one documented operation (`rider_vehicles`) missing from the gateway as the distractor in
the other direction — add a second of either and the room has two answers. In `mass` the
answer is the one entitlement field that is simultaneously *different* on the staff account,
*internal* and *stored*; `payout_account` is kept out of the entitlement table precisely
because it would otherwise be a second candidate, so do not "complete" that table from the
model. In `rate` the highest-volume account is deliberately not the one that fell, and the
memo's five-per-address-per-minute ceiling is actually true of the log — regenerate rather
than hand-editing lines. In `cors` the flaw is a **prefix** match, so every refused origin
must be one a prefix match would refuse (a suffix-match variant would make `notcontoso.com`
a second answer). The seal is keyed on the `bola`, `mass` and `graphql` answers joined with
slashes, in that order, lowercase, so changing any of those three means regenerating
`D.handover.sealed` (the key is in the organizer key, not here).
`API{all_endpoints_are_authenticated}`, planted as the gateway vendor's acceptance-note
quote, is a deliberate decoy — the grader names it as the claim the engagement exists to
disprove.

Puzzle data was machine-generated, then re-solved by an independent script (9/9) with
uniqueness asserted: 1 undocumented business route of 16, 1 cross-tenant 200 of 9 probes,
1 reused signature of 6 captures, 1 uncovered privileged verb of 7 probes, 1 stored
internal field of 8 entitlements, 1 brute-forced account that is not the loudest of 4,
1 mutation of 8 in neither the client catalogue nor the resolver audit, and 1 reflected
non-allowlisted origin of 8 preflights. The page's own JS was then run under node twice:
once to confirm it grades all nine and rejects 16 near-misses, and once against a DOM stub
so that every evidence renderer, the console and the endpoint view actually execute. No
answer appears in the shipped file in cleartext. Answer key is **not** in the repo.
The guessability caveat recorded for Krampus Protocol applies here too.

Content is fictional throughout and uses only reserved names: `contoso.com`, `.example`
hosts, and the `203.0.113.0/24` and `198.51.100.0/24` documentation address blocks.

### Header
The brand text in the top-left is an `<a href="/">` (`.brand` class) — the home button.
Each template carries its own copy of the header markup, so a header change means editing
all of them (`HEADER_HTML` is currently unused/dead code).

### Session signing key (do not revert)
`app.secret_key` comes from `_load_secret_key()`: `CTF_SECRET_KEY` env var →
`CTF_SECRET_KEY_FILE` (default `/data/secret_key`, mode 0600) → generate and
persist. `/data` is the `ctf-state` named volume, so the key — and therefore every
student's solved challenges — survives `docker compose up -d --build`.
A per-process `secrets.token_hex()` key (the original behavior) logged everyone out
on each redeploy and would break outright under more than one worker, since each
worker would sign cookies with a different key. `docker compose down -v` destroys
the volume and the key; use plain `down`/`restart`.

### Flag grading
`grade_submission()` (not a bare `==`) handles every submission. `normalize_flag()`
strips zero-width characters, BOM, non-breaking spaces and smart quotes, collapses
whitespace and case-folds, so copy-paste artifacts never cost a student an attempt.
**Flags are case-insensitive.** Failures return a targeted message: right answer
without the `FLAG{}` wrapper, a valid flag for a different challenge, correct shape
with wrong contents, or empty input. These messages contain `<code>` tags and are
rendered with `{{ error|safe }}` on the challenge page — they are app-authored
constants and never interpolate user input. The **index** banner is fed from a
query parameter and must stay escaped.

### Instructor view (`/instructor`)
Anonymous aggregate counters only — attempts and solves per challenge plus a count
of sessions started — held in process memory under `_STATS_LOCK`, never written to
disk, reset on container restart (so the numbers cover one club meeting). Rows sort
by **failed attempts per solve**, which surfaces the challenge that's burning the
room. No identities and no submitted values are stored.

Deliberately **not** token-gated: the whole site already sits behind one shared
nginx basic-auth password and the data is anonymous aggregate. It is intentionally
**not linked from the student nav** — reachable by URL, to keep the student UI
focused. A re-submit of an already-solved challenge and an empty submission are
both excluded from the counts.

A scoreboard was considered and **deliberately rejected** — scoring stays
session-only so there is no student PII anywhere in the app.

### Startup
- `init_db()` creates `/tmp/users.db` with an `admin` and a `guest` user for challenge 19 (credentials are in `init_db()`)
- `/flag18.txt` is written at Docker build time (not at runtime)

### Scoring
- Session-based (`session['solved']` set, `session['score']` int)
- `TOTAL_POINTS` derived from the CHALLENGES list at module load
- No persistent scoreboard — refreshing resets score (intentional for a training environment)

### Challenge Data Structure
Each challenge in the `CHALLENGES` list is a dict:
```python
{
    "id": int,
    "title": str,
    "category": str,
    "skill": str,
    "story": str,          # flavor text shown to student
    "flag": str,           # correct answer
    "points": int,
    "notes": [             # 4 collapsible training notes per challenge
        ("Label", "HTML text"),
        ...
    ]
}
```

### Progressive hints
Each challenge carries `c["hints"]`: three click-to-reveal tiers rendered as native
`<details>` elements (nudge → method → exact command). Tiers 1-2 are authored in
`HINT_TIERS`; tier 3 is lifted automatically from the legacy `<b>Hint:</b>` line
that used to sit visible in the story, by `_split_inline_hint()`. **Do not put the
solution back in the story** — the always-visible command was the problem this
replaced. Hints are hidden once the challenge is solved.

### Planted source comment (`source_comment`)
A challenge with `"source_comment": True` (currently only #4, *View Source*) gets an
HTML comment emitted in `CHALLENGE_PAGE`'s `<head>`, just after `<title>`, carrying
that challenge's own `flag`. This is the only place a flag is deliberately served to
the browser. The key existed on challenge 4 for a while with **no code reading it**,
which made the challenge unsolvable — if you touch that template block, re-check
`/challenge/4` actually contains the comment. Worded as a developer TODO rather than
a bare `FLAG{}` so students practise spotting a realistic leak.

### Post-solve takeaway
`TAKEAWAYS[id]` is one line shown in the solved banner, plus a prominent
`.next-cta` to the next challenge (or back to the ladder on #20), and the Training
Notes auto-expand. Solving used to display only a point total.

### Writing a new club document
Quick-reference PDFs are authored as HTML in `docs_src/` and printed with headless
Chrome; `docs_src/README.md` has the exact command and the palette/type scale, which
were extracted from the original `What_is_a_CTF.pdf` so new documents match the house
style. Keep the source — restyle by editing CSS, don't re-author the PDF.

Filenames matter: `/docs` derives the displayed title from the filename, turning `_`
and `-` into spaces. `docs_src/` is deliberately **outside** `docs/`, so build sources
aren't served as documents.

### Per-challenge further reading
`DOC_LINKS[id]` lists PDF filenames from `docs/`. `_prepare_challenges()` resolves
them against `DOCS_DIR` at import and drops any that don't exist, so renaming a PDF
removes the link instead of producing a dead one.

### Tracks / modules
`MODULES` is the ordered track list (slug, name, icon, level, blurb, **section**);
`MODULE_BY_SLUG` indexes it. Every challenge carries `module`, and
`_prepare_challenges()` defaults anything missing one to `DEFAULT_MODULE`
(`"foundations"`), so the original 20 needed no edits. `module_progress()` builds the
index's per-track counts/points/percent and `module_neighbours()` gives prev/next
**within a track** — challenge navigation no longer assumes `id ± 1`.

**Sections:** each module has a `section` (`"Fundamentals"` | `"Networking"` |
`"Blue Team"`); `SECTION_ORDER` sets the heading order on `/`. `INDEX_PAGE` loops
`SECTION_ORDER` and renders a `.track-section` heading plus a `.tracks` grid of the
modules whose `section` matches (`{% for m in modules if m.section == sec %}`). Tiles
appear in `MODULES` order within their section.

Routes: `/` is the track picker (`INDEX_PAGE`), `/module/<slug>` is one track's grid
(`MODULE_PAGE`, which is the old index page). An unknown slug redirects to `/`.

**Adding a track:** append to `MODULES` (include a `section`), set `module` on the new
challenges. If the section is new, add it to `SECTION_ORDER`. The category rows inside a
track are derived from that track's challenges only.

### Challenge artifacts
`challenge_files/generate.py` builds every artifact at Docker build time, including
packet captures. `challenge_files/pcapgen.py` is a dependency-free pcap writer
(classic libpcap format, hand-built Ethernet/IPv4/TCP/UDP with correct checksums,
plus `TcpStream` for full handshake/data/teardown conversations and `dns_query`).
**No scapy in the image.** Captures were validated against tshark 4.6.9: HTTP, DNS,
and Telnet all dissect correctly and no checksum is flagged bad.

Two artifacts deliberately contain **no plaintext flag** — `dns_traffic.pcap`
(hex-encoded across subdomain labels) and `phish_04.eml` (base64 attachment) —
because decoding is the skill being taught. Don't "fix" them by embedding the flag.

`/files/<name>` serves these from `FILES_DIR`, resolved relative to `app.py`
(it was hardcoded to `/app/challenge_files`, which broke every download outside
Docker). The route **refuses any `.py`/`.pyc`** — `generate.py` and `pcapgen.py`
live in `FILES_DIR` and hard-code ~18 flags, so serving them handed out half the
answer key to anyone who guessed the URL. Keep that block if you touch the route;
don't allow-list by filename (a new build script would leak). Student artifacts
(.pcap/.eml/.log/.png/.pdf/.txt/.bin) are unaffected.

### Shared header (`SITE_HEADER`)
One header definition for all pages. `header_ctx(active, show_stats=True)` supplies
`active` (`"challenges"` | `"docs"` | `"instructor"`), the score chip values and
`total_challenges`; the active nav link gets `aria-current="page"`. The four
duplicated inline `<header>` blocks are gone — a nav change is now one edit.
`HEADER_HTML` (dead code) was replaced by this.

### Derived counts — do not hardcode
`TOTAL_CHALLENGES` and `CATEGORY_ORDER` (first-appearance order of categories) are
derived from `CHALLENGES`. The index previously hardcoded a nine-name category list,
so a challenge in a new category rendered **nowhere**; templates now take
`categories=CATEGORY_ORDER` and `total_challenges`. There are no literal `20`s left
in the templates.

### Self-hosted font
JetBrains Mono (400/700) is served from `static/fonts/` via `@font-face` in
`BASE_STYLE`, with `static/fonts.css` for the inline challenge sub-pages. **No page
requests fonts.googleapis.com any more** — the site renders identically on a
locked-down network or an offline lab VM, and no student request leaves for a third
party. Licence: SIL OFL, `static/fonts/OFL.txt` (redistribution is permitted; keep
that file).

### Copy buttons
`addCopyButtons()` on the challenge page adds a copy control to every `.block-code`
and to any inline `<code>` of 12+ characters. Progressive enhancement — with JS off
the page is unchanged. Clipboard API with a `textarea` + `execCommand` fallback for
non-HTTPS contexts.

### Collapsible Training Notes
Each challenge page has a `▶ Training Notes` section (`.notes-section` CSS class) that toggles open/closed via `toggleNotes()` JS. The 4 notes per challenge cover: concept, recognition pattern, real-world context, and tools.

---

## Docker

### Build & Run
```bash
docker compose up -d --build
```

### What happens at build time
1. `pip install -r requirements.txt`
2. `python challenge_files/generate.py` — writes all challenge files relative to its own location (uses `pathlib.Path(__file__).parent.resolve()`)
3. Writes the challenge 18 flag to `/flag18.txt`

### Port binding
- docker-compose.yml binds `"127.0.0.1:9300:9300"` — the app is only reachable through nginx. Keep it this way in production: Docker-published ports bypass `ufw`, so `"9300:9300"` would expose the intentionally vulnerable app directly on the public IP.
- Local development: `http://localhost:9300` works as-is.

---

## Deployment (Production)

### Server setup (Linode Ubuntu 24.04)
```bash
apt update && apt upgrade -y
apt install -y docker.io docker-compose-v2 git nginx certbot python3-certbot-nginx
systemctl enable --now docker
ufw allow OpenSSH && ufw allow 'Nginx Full' && ufw enable
git clone https://github.com/TomRenzulli/CTF_GAMES.git /opt/beractf   # private repo: use a read-only deploy key, not a PAT in the URL (it gets saved in .git/config)
cd /opt/beractf
docker compose up -d --build
```

### Access control (required)
Challenge 18 is a real command injection, so anyone who can reach the site can run commands in the container. Put the site behind auth:
```bash
apt install -y apache2-utils
htpasswd -c /etc/nginx/.htpasswd student   # share this password with the club
```
Or restrict by IP with `allow <club-cidr>; deny all;` in the `location` block.

### nginx config (`/etc/nginx/sites-available/beractf`)
```nginx
server {
    listen 80;
    server_name ctf.shouldiclickthislink.com;
    location / {
        auth_basic "Cyber CTF";
        auth_basic_user_file /etc/nginx/.htpasswd;
        proxy_pass http://127.0.0.1:9300;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

### TLS
```bash
certbot --nginx -d ctf.shouldiclickthislink.com
```

### Cloudflare DNS
- A record: `ctf` → Linode IP
- Proxy: **DNS only (grey cloud)** during cert issuance; optionally enable orange cloud after
- If proxied: set SSL/TLS mode to **Full (strict)**

### Pulling updates
```bash
cd /opt/beractf && git pull && docker compose up -d --build
```

---

## Favicon
- `FAVICON_SVG` in `app.py` holds an inline SVG shield (neon `#00ff9d` outline, `#2de2ff` check) — no static dir, no binary asset.
- Served at `/favicon.svg`; `/favicon.ico` 302-redirects to it so the smaller inline-HTML pages get an icon too.
- `FAVICON_LINK` is interpolated into the `<head>` of `INDEX_PAGE`, `CHALLENGE_PAGE`, and `DOCS_PAGE`.

---

## Development Notes
- `app.py` runs Flask's built-in server with `debug=False` — never turn debug on in production (the Werkzeug debugger allows code execution); consider gunicorn for heavier load
- The SQLite DB is ephemeral — it resets every time the container restarts (intentional)
- Challenge 18 uses `subprocess.run()` with shell injection — intentionally vulnerable; only expose it behind nginx auth or an IP allowlist (see Deployment)
- `generate.py` uses `pathlib` for cross-environment path resolution — do not hardcode paths
