"""
Cyber Training Academy — 20-Flag Beginner Progression CTF
Single container, port 9300.
Each flag teaches exactly one concept before the next builds on it.
"""
from flask import (Flask, request, render_template_string,
                   redirect, url_for, session, send_from_directory,
                   Response)
import secrets, base64, sqlite3, os, subprocess, hashlib, threading

app = Flask(__name__)


def _load_secret_key():
    """Stable signing key so student progress survives a restart or redeploy.

    A key generated per process would invalidate every session cookie on each
    `docker compose up --build`, wiping everyone's solves mid-meeting, and would
    break outright under multiple workers (each worker signing with its own key).
    Priority: CTF_SECRET_KEY env var -> key file -> freshly generated key file.
    """
    env_key = os.environ.get("CTF_SECRET_KEY", "").strip()
    if env_key:
        return env_key

    key_path = os.environ.get("CTF_SECRET_KEY_FILE", "/data/secret_key")
    try:
        with open(key_path, "r", encoding="utf-8") as fh:
            stored = fh.read().strip()
        if stored:
            return stored
    except OSError:
        pass

    generated = secrets.token_hex(32)
    try:
        # 0o600: readable only by the app user.
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(generated)
    except OSError:
        # Read-only filesystem: fall back to an in-process key. Sessions still
        # work for the life of the container; set CTF_SECRET_KEY to persist.
        print("WARNING: could not persist session key to "
              f"{key_path}; set CTF_SECRET_KEY to keep progress across restarts.")
    return generated


app.secret_key = _load_secret_key()

# ── Challenge registry ────────────────────────────────────────────────────────
CHALLENGES = [
    # 1-3: Encoding
    {
        "id": 1, "title": "01 · Base64 Basics",
        "category": "Encoding",
        "skill": "Decoding Base64",
        "story": "An analyst found this string in a config file: <code>RkxBR3tiYXNlNjRfaXNfbm90X2VuY3J5cHRpb259</code><br><br>"
                 "It's Base64-encoded. Decode it to find the flag.<br><br>"
                 "<b>Hint:</b> In your terminal: <code>echo 'RkxBR3tiYXNlNjRfaXNfbm90X2VuY3J5cHRpb259' | base64 -d</code>",
        "flag": "FLAG{base64_is_not_encryption}",
        "points": 50,
        "notes": [
            ("What is Base64?", "Base64 is an encoding scheme that converts binary data into a string of 64 printable ASCII characters (A–Z, a–z, 0–9, +, /). It's used to safely transmit binary data over text-based channels like email or JSON APIs. It is <b>not</b> encryption — anyone can decode it instantly."),
            ("How to spot it", "Base64 strings typically end with one or two <code>=</code> padding characters and only use letters, numbers, <code>+</code>, and <code>/</code>. Length is always a multiple of 4."),
            ("Real-world use", "You'll find Base64 everywhere: JWT tokens, email attachments (MIME), embedded images in HTML (<code>data:image/png;base64,...</code>), and API credentials. Attackers also use it to obfuscate payloads in phishing documents."),
            ("Key tools", "<code>base64 -d</code> (Linux/Mac) &nbsp;·&nbsp; <code>certutil -decode</code> (Windows) &nbsp;·&nbsp; <a href='https://gchq.github.io/CyberChef/' target='_blank'>CyberChef</a> → 'From Base64' &nbsp;·&nbsp; Python: <code>import base64; base64.b64decode(s)</code>"),
        ],
    },
    {
        "id": 2, "title": "02 · Hex Signals",
        "category": "Encoding",
        "skill": "Decoding hexadecimal",
        "story": "Download the intercepted signal file and decode the hex string inside it.<br><br>"
                 "<a href='/files/signal.txt' class='btn-link'>⬇ Download signal.txt</a><br><br>"
                 "<b>Hint:</b> <code>echo '46 4c 41 47...' | xxd -r -p</code> &nbsp;or use CyberChef → 'From Hex'",
        "flag": "FLAG{hex_decoded_you_found_me}",
        "points": 50,
        "notes": [
            ("What is Hex encoding?", "Hexadecimal (base-16) uses digits 0–9 and letters A–F to represent each byte as exactly two characters. Every character you type has an ASCII code, and that code can be written in hex. 'A' = 0x41, 'F' = 0x46, 'L' = 0x4C, etc."),
            ("Why do analysts see hex?", "Network packet captures, memory dumps, file headers, and disassembled shellcode all appear in hex. Recognising hex-encoded data on sight is a core analyst skill."),
            ("Common hex signatures", "<code>FF D8 FF</code> = JPEG &nbsp;·&nbsp; <code>89 50 4E 47</code> = PNG &nbsp;·&nbsp; <code>4D 5A</code> = Windows EXE &nbsp;·&nbsp; <code>25 50 44 46</code> = PDF. These are called <em>magic bytes</em>."),
            ("Key tools", "<code>xxd</code>, <code>xxd -r -p</code> to reverse &nbsp;·&nbsp; <code>python3 -c \"print(bytes.fromhex('...')\"</code> &nbsp;·&nbsp; CyberChef → 'From Hex'"),
        ],
    },
    {
        "id": 3, "title": "03 · Binary Message",
        "category": "Encoding",
        "skill": "Reading binary / ASCII",
        "story": "Download the binary transmission and convert each 8-bit group to its ASCII character.<br><br>"
                 "<a href='/files/binary_message.txt' class='btn-link'>⬇ Download binary_message.txt</a><br><br>"
                 "<b>Hint:</b> Use CyberChef → 'From Binary', or Python: <code>int('01000110', 2)</code> → <code>chr()</code>",
        "flag": "FLAG{bits_and_bytes_101}",
        "points": 50,
        "notes": [
            ("Bits and bytes", "A <em>bit</em> is a single 0 or 1. A <em>byte</em> is 8 bits. Modern computers store everything as bytes. The ASCII standard maps each printable character to a number 0–127, which fits in 7 bits (we use 8 with a leading zero)."),
            ("ASCII quick reference", "'A' = 65 = 01000001 &nbsp;·&nbsp; 'Z' = 90 = 01011010 &nbsp;·&nbsp; 'a' = 97 = 01100001 &nbsp;·&nbsp; '0' (digit) = 48 = 00110000. Notice uppercase letters differ from lowercase by exactly one bit (bit 5)."),
            ("Why this matters", "When you analyse malware, network traffic, or embedded firmware you often work with raw bytes. Being comfortable converting between binary, hex, decimal, and ASCII is foundational."),
            ("Key tools", "CyberChef → 'From Binary' &nbsp;·&nbsp; Python: <code>chr(int('01000001', 2))</code> &nbsp;·&nbsp; <code>man ascii</code> in your terminal shows the full table"),
        ],
    },
    # 4-5: Recon
    {
        "id": 4, "title": "04 · View Source",
        "category": "Recon",
        "skill": "Reading HTML page source",
        "story": "Developers sometimes leave things in the source code they shouldn't.<br><br>"
                 "Right-click this page and choose <b>View Page Source</b> (or press <kbd>Ctrl+U</kbd> / <kbd>Cmd+U</kbd>).<br>"
                 "Search for the flag hidden in an HTML comment.<br><br>"
                 "<b>Hint:</b> HTML comments look like <code>&lt;!-- this is a comment --&gt;</code>",
        "flag": "FLAG{source_code_tells_all}",
        "points": 75,
        "source_comment": True,
        "notes": [
            ("What is page source?", "Every webpage your browser renders is built from HTML sent by the server. The browser interprets and displays it, but the raw text is always there — right-click → View Page Source (or Ctrl+U). Comments, hidden form fields, API keys, and internal paths are commonly found here."),
            ("What to look for", "HTML comments (<code>&lt;!-- --&gt;</code>), hidden inputs (<code>&lt;input type='hidden'&gt;</code>), commented-out code blocks, hardcoded credentials, and internal paths or filenames referenced in scripts."),
            ("Real-world finding", "Bug bounty hunters routinely find API keys, internal endpoint URLs, staging credentials, and developer notes in page source. In 2021, a researcher found AWS keys in a Fortune 500 company's public JS bundle."),
            ("Key tools", "<kbd>Ctrl+U</kbd> / <kbd>Cmd+U</kbd> for full source &nbsp;·&nbsp; Browser DevTools (F12) → Elements for the live DOM &nbsp;·&nbsp; <kbd>Ctrl+F</kbd> to search source for keywords like 'key', 'pass', 'secret', 'TODO', 'FLAG'"),
        ],
    },
    {
        "id": 5, "title": "05 · HTTP Headers",
        "category": "Recon",
        "skill": "Inspecting HTTP response headers",
        "story": "Servers sometimes leak information in HTTP response headers that aren't visible on the page.<br><br>"
                 "Send a request to <code>/header-challenge</code> and inspect the response headers.<br><br>"
                 "<b>Hint:</b> <code>curl -I http://localhost:9300/header-challenge</code> &nbsp;or use browser DevTools → Network tab → click the request → Headers",
        "flag": "FLAG{http_headers_talk_too_much}",
        "points": 75,
        "notes": [
            ("What are HTTP headers?", "HTTP headers are metadata sent alongside every web request and response. They control caching, authentication, content type, security policies, and more. They're invisible to regular users but readable with any developer tool."),
            ("Headers that leak info", "<code>Server: Apache/2.4.1</code> reveals software versions &nbsp;·&nbsp; <code>X-Powered-By: PHP/7.2</code> reveals language/version &nbsp;·&nbsp; <code>X-Debug-Token</code> reveals debug info &nbsp;·&nbsp; Custom headers like <code>X-Internal-Path</code> sometimes appear in misconfigured apps."),
            ("Security headers to know", "<code>Content-Security-Policy</code>, <code>X-Frame-Options</code>, <code>Strict-Transport-Security</code>, and <code>X-Content-Type-Options</code> are headers that <em>defend</em> against attacks. Their absence is itself a finding on a pentest."),
            ("Key tools", "<code>curl -I &lt;url&gt;</code> for headers only &nbsp;·&nbsp; <code>curl -v</code> for full request+response &nbsp;·&nbsp; Browser DevTools → Network → click any request → Headers tab &nbsp;·&nbsp; Burp Suite intercept proxy"),
        ],
    },
    # 6-7: File Analysis
    {
        "id": 6, "title": "06 · Strings Search",
        "category": "File Analysis",
        "skill": "Using the `strings` command",
        "story": "Binary files can contain readable text hidden among the garbage bytes.<br><br>"
                 "<a href='/files/mystery.bin' class='btn-link'>⬇ Download mystery.bin</a><br><br>"
                 "Run <code>strings mystery.bin</code> and look for the flag among the output.<br><br>"
                 "<b>Hint:</b> <code>strings mystery.bin | grep FLAG</code>",
        "flag": "FLAG{strings_reveals_all_secrets}",
        "points": 100,
        "notes": [
            ("What does `strings` do?", "The <code>strings</code> command scans any file — binary or text — and extracts sequences of printable ASCII characters that are at least 4 characters long (configurable with <code>-n</code>). Malware analysts use it as a first-pass triage tool on every suspicious file."),
            ("What you find with strings", "Malware often contains hardcoded C2 server URLs, registry keys it will modify, error messages, debug strings, and sometimes credentials — all readable with <code>strings</code>. It's always the first command run on an unknown binary."),
            ("Limitations", "Sophisticated malware obfuscates its strings (XOR encoding, base64, etc.) to defeat <code>strings</code> analysis. When strings comes up empty, the next step is dynamic analysis or disassembly."),
            ("Key tools", "<code>strings &lt;file&gt;</code> &nbsp;·&nbsp; <code>strings -n 8 &lt;file&gt;</code> (longer minimum) &nbsp;·&nbsp; <code>strings &lt;file&gt; | grep -i password</code> &nbsp;·&nbsp; <code>floss</code> (FireEye's deobfuscating strings tool)"),
        ],
    },
    {
        "id": 7, "title": "07 · Wrong Extension",
        "category": "File Analysis",
        "skill": "Using the `file` command / magic bytes",
        "story": "Not every file is what its extension says it is.<br><br>"
                 "<a href='/files/definitely_a_text_file.txt' class='btn-link'>⬇ Download definitely_a_text_file.txt</a><br><br>"
                 "Run <code>file definitely_a_text_file.txt</code> to see what it really is, then open it with the right tool.<br><br>"
                 "<b>Hint:</b> If <code>file</code> says it's a ZIP, try: <code>unzip definitely_a_text_file.txt</code>",
        "flag": "FLAG{file_command_knows_all}",
        "points": 100,
        "notes": [
            ("What are magic bytes?", "Every file format has a signature — a specific sequence of bytes at the start of the file that identifies its true type. The OS extension is just a label; the <code>file</code> command reads the actual bytes. A renamed .exe is still an executable."),
            ("Common magic bytes", "<code>FF D8 FF</code> = JPEG &nbsp;·&nbsp; <code>89 50 4E 47</code> = PNG &nbsp;·&nbsp; <code>50 4B 03 04</code> = ZIP (also .docx/.xlsx — Office files are ZIPs!) &nbsp;·&nbsp; <code>4D 5A</code> = Windows PE executable &nbsp;·&nbsp; <code>7F 45 4C 46</code> = Linux ELF executable"),
            ("Why attackers do this", "Malware is often disguised as a .pdf, .jpg, or .txt to bypass filters and trick users. A phishing attachment named 'invoice.pdf' might actually be a .exe renamed with a .pdf extension. The <code>file</code> command sees through this."),
            ("Key tools", "<code>file &lt;filename&gt;</code> &nbsp;·&nbsp; <code>xxd &lt;file&gt; | head -2</code> to see raw bytes &nbsp;·&nbsp; <a href='https://en.wikipedia.org/wiki/List_of_file_signatures' target='_blank'>File Signatures Wiki</a> &nbsp;·&nbsp; <code>binwalk</code> to find embedded files"),
        ],
    },
    # 8-9: Crypto
    {
        "id": 8, "title": "08 · ROT13",
        "category": "Crypto",
        "skill": "ROT13 / Caesar cipher",
        "story": "A classic. This message was 'encrypted' with ROT13:<br><br>"
                 "<code class='block-code'>SYNT{ebg13_vf_whfg_n_cneebg}</code><br><br>"
                 "Rotate each letter 13 positions back to read the flag.<br><br>"
                 "<b>Hint:</b> <code>echo 'SYNT{ebg13_vf_whfg_n_cneebg}' | tr 'A-Za-z' 'N-ZA-Mn-za-m'</code>",
        "flag": "FLAG{rot13_is_just_a_parrot}",
        "points": 100,
        "notes": [
            ("What is ROT13?", "ROT13 ('rotate by 13') shifts every letter 13 places in the alphabet. A→N, B→O, ..., N→A. Because the alphabet has 26 letters, applying ROT13 twice returns the original — it's its own inverse. It's also a special case of the Caesar cipher."),
            ("Is it real encryption?", "No. ROT13 provides zero confidentiality. It was originally used on Usenet to hide spoilers and offensive jokes — just enough friction to require intent to read. Anyone can decode it instantly. Never use it for security."),
            ("Caesar cipher history", "Julius Caesar reportedly used a shift-by-3 cipher for military communications. ROT13 is shift-by-13. Modern cryptography replaced all substitution ciphers because they're trivially broken by frequency analysis."),
            ("Key tools", "<code>tr 'A-Za-z' 'N-ZA-Mn-za-m'</code> &nbsp;·&nbsp; <code>python3 -c \"import codecs; print(codecs.decode('SYNT{...}', 'rot13'))\"</code> &nbsp;·&nbsp; CyberChef → 'ROT13'"),
        ],
    },
    {
        "id": 9, "title": "09 · Caesar Brute Force",
        "category": "Crypto",
        "skill": "Brute-forcing Caesar cipher (26 shifts)",
        "story": "This message was shifted by an unknown amount. Try all 26 possibilities:<br><br>"
                 "<code class='block-code'>IODJ{brx_euxwh_wkh_vkliw}</code><br><br>"
                 "One of the 26 rotations will produce a readable <code>FLAG{...}</code>.<br><br>"
                 "<b>Hint:</b> CyberChef → 'ROT13 Brute Force', or write a loop in Python:<br>"
                 "<code>for i in range(26): print(i, ''.join(chr((ord(c)-65-i)%26+65) if c.isupper() else c for c in msg))</code>",
        "flag": "FLAG{you_brute_the_shift}",
        "points": 125,
        "notes": [
            ("What is brute force?", "Brute force means trying every possible value until one works. For a Caesar cipher, there are only 26 possible keys (shifts 0–25) — so you can check all of them in under a second. Brute force is only practical when the keyspace is small."),
            ("Frequency analysis", "Even without brute force, Caesar ciphers can be broken by frequency analysis: 'E' is the most common letter in English (~13%), so whichever ciphertext letter appears most often was probably 'E'. Shift by that difference and you have the key."),
            ("When brute force doesn't work", "Modern encryption (AES-256) has 2^256 possible keys — more than atoms in the observable universe. Trying all of them would take longer than the age of the universe even with all computers ever built. Good encryption is brute-force-proof."),
            ("Key tools", "CyberChef → 'ROT13 Brute Force' &nbsp;·&nbsp; <a href='https://www.dcode.fr/caesar-cipher' target='_blank'>dcode.fr Caesar solver</a> &nbsp;·&nbsp; Python loop with <code>chr((ord(c) - shift - 65) % 26 + 65)</code>"),
        ],
    },
    # 10-11: Web Basics
    {
        "id": 10, "title": "10 · Cookie Monster",
        "category": "Web",
        "skill": "Reading and editing browser cookies",
        "story": "This app trusts a cookie to decide who you are.<br><br>"
                 "Visit <a href='/cookie-challenge' class='btn-link'>/cookie-challenge</a> — you'll be told you're a 'guest'.<br><br>"
                 "Open DevTools → Application → Cookies. Change the <code>role</code> cookie value to <code>admin</code>, then refresh.<br><br>"
                 "<b>Hint:</b> Never trust client-side values. The server should always re-verify identity.",
        "flag": "FLAG{cookies_are_not_auth}",
        "points": 125,
        "notes": [
            ("What are cookies?", "Cookies are small key=value strings that the server sends to your browser and the browser automatically includes in every subsequent request. They're used for session management, preferences, and tracking. They live in your browser and <em>you</em> can edit them."),
            ("The trust problem", "Any value stored on the client side — cookies, localStorage, hidden form fields, URL parameters — can be modified by the user. Trusting <code>role=admin</code> in a cookie without server-side verification is a critical auth flaw."),
            ("Secure cookie practices", "Production apps should use signed/encrypted session tokens (not readable plaintext), set <code>HttpOnly</code> (no JS access), <code>Secure</code> (HTTPS only), and <code>SameSite=Strict</code> flags. The role check happens on the server using a DB lookup, never the cookie value."),
            ("Key tools", "Browser DevTools → Application tab → Cookies &nbsp;·&nbsp; <code>document.cookie</code> in the console &nbsp;·&nbsp; Burp Suite to intercept and modify mid-flight &nbsp;·&nbsp; <code>curl --cookie 'role=admin'</code>"),
        ],
    },
    {
        "id": 11, "title": "11 · URL Parameters",
        "category": "Web",
        "skill": "Manipulating URL query parameters",
        "story": "Some apps pass sensitive data in the URL itself.<br><br>"
                 "Visit <a href='/param-challenge?user=guest' class='btn-link'>/param-challenge?user=guest</a><br><br>"
                 "Modify the URL parameter to access the admin area and grab the flag.<br><br>"
                 "<b>Hint:</b> Change <code>?user=guest</code> to <code>?user=admin</code> in the address bar.",
        "flag": "FLAG{url_params_are_not_access_control}",
        "points": 125,
        "notes": [
            ("What are URL parameters?", "The query string is the part of a URL after <code>?</code>. It's a list of <code>key=value</code> pairs separated by <code>&amp;</code>. Example: <code>/search?q=hello&amp;page=2</code>. Both the server and the user can see and modify these values."),
            ("Why this is a vulnerability", "Using a URL parameter for access control (<code>?admin=true</code>, <code>?role=user</code>, <code>?userid=1337</code>) is called an Insecure Direct Object Reference (IDOR) or broken access control — one of the OWASP Top 10 most critical web vulnerabilities."),
            ("Real-world examples", "IDOR bugs have exposed millions of records. In 2020, a researcher found that changing a numeric ID in a URL parameter exposed any user's private data on a major platform. These bugs earn significant bug bounty payouts."),
            ("Key tools", "Just the address bar &nbsp;·&nbsp; Burp Suite Repeater for systematic testing &nbsp;·&nbsp; <code>curl 'http://site/page?user=admin'</code> &nbsp;·&nbsp; Browser DevTools → Network to see all parameters being sent"),
        ],
    },
    # 12-13: Logic / Hidden Paths
    {
        "id": 12, "title": "12 · robots.txt",
        "category": "Recon",
        "skill": "Checking robots.txt for hidden paths",
        "story": "Webmasters use <code>robots.txt</code> to tell search engines which pages NOT to index.<br>"
                 "Ironically this is often a roadmap to sensitive areas.<br><br>"
                 "Check <a href='/robots.txt' class='btn-link'>/robots.txt</a> and visit the disallowed path.<br><br>"
                 "<b>Hint:</b> <code>curl http://localhost:9300/robots.txt</code>",
        "flag": "FLAG{robots_txt_is_not_a_lock}",
        "points": 150,
        "notes": [
            ("What is robots.txt?", "robots.txt is a plain text file at the root of a website (<code>/robots.txt</code>) that tells search engine crawlers which pages they should <em>not</em> index. It's a convention, not a security control — any browser or script can still access disallowed paths."),
            ("Why it leaks info", "Webmasters use <code>Disallow:</code> entries to hide admin panels, staging environments, internal tools, and backup files from search results. This creates a public roadmap of sensitive paths. Every penetration tester checks robots.txt first."),
            ("It's not security", "robots.txt is a request, not enforcement. Adding <code>Disallow: /admin</code> does not prevent anyone from visiting <code>/admin</code> — it only asks Google not to index it. Actual access control requires authentication on the server."),
            ("Key tools", "<code>curl https://target.com/robots.txt</code> &nbsp;·&nbsp; Check it manually during every web recon &nbsp;·&nbsp; Recon tools like <code>amass</code>, <code>subfinder</code>, and Burp Suite's spider check it automatically"),
        ],
    },
    {
        "id": 13, "title": "13 · Directory Guessing",
        "category": "Recon",
        "skill": "Discovering hidden endpoints by guessing",
        "story": "Not all pages are linked from the navigation. Common paths like <code>/admin</code>, "
                 "<code>/backup</code>, <code>/secret</code>, <code>/flag</code> are often forgotten.<br><br>"
                 "Poke around this app — one of these common paths has a flag waiting:<br>"
                 "<code>/admin</code> &nbsp; <code>/backup</code> &nbsp; <code>/secret</code> &nbsp; <code>/dev</code><br><br>"
                 "<b>Hint:</b> Tools like <code>gobuster</code> or <code>ffuf</code> automate this. For now, just try them manually.",
        "flag": "FLAG{hidden_paths_hide_in_plain_sight}",
        "points": 150,
        "notes": [
            ("What is directory busting?", "Web servers often have pages and files that aren't linked anywhere in the UI but are still accessible if you know the path. Directory busting (or content discovery) uses wordlists of common names to find them automatically."),
            ("Common paths to always try", "<code>/admin</code>, <code>/administrator</code>, <code>/backup</code>, <code>/config</code>, <code>/debug</code>, <code>/dev</code>, <code>/.env</code>, <code>/api</code>, <code>/test</code>, <code>/old</code>, <code>/staging</code>, <code>/.git</code>. Exposed <code>.git</code> repos are an especially high-severity finding."),
            ("Wordlists", "The SecLists repository contains wordlists with thousands of common path names gathered from real applications. <code>gobuster</code> and <code>ffuf</code> use these to send hundreds of requests per second and report which paths return 200 OK instead of 404."),
            ("Key tools", "<code>gobuster dir -u http://target -w /usr/share/wordlists/dirb/common.txt</code> &nbsp;·&nbsp; <code>ffuf -u http://target/FUZZ -w wordlist.txt</code> &nbsp;·&nbsp; <code>dirsearch</code> &nbsp;·&nbsp; Burp Suite → Engagement Tools → Discover Content"),
        ],
    },
    # 14-15: File Formats
    {
        "id": 14, "title": "14 · Image Metadata",
        "category": "Forensics",
        "skill": "Extracting EXIF / metadata from images",
        "story": "Images carry hidden metadata — camera model, GPS coordinates, author, and sometimes flags.<br><br>"
                 "<a href='/files/training_badge.png' class='btn-link'>⬇ Download training_badge.png</a><br><br>"
                 "Inspect its metadata to find the flag.<br><br>"
                 "<b>Hint:</b> <code>exiftool training_badge.png</code> or use CyberChef → Extract EXIF, "
                 "or: <code>strings training_badge.png | grep FLAG</code>",
        "flag": "FLAG{metadata_hides_in_plain_sight}",
        "points": 150,
        "notes": [
            ("What is image metadata?", "Digital images contain far more than pixels. EXIF (Exchangeable Image File Format) metadata is embedded in JPEG and PNG files and stores: camera make/model, lens, shutter speed, GPS coordinates, timestamp, software used, and custom text fields."),
            ("Privacy and OPSEC implications", "Every photo taken on a smartphone includes GPS coordinates unless you've disabled geotagging. Journalists, activists, and whistleblowers have been located by GPS data in photos they posted publicly. John McAfee was found in Belize this way in 2012."),
            ("PNG tEXt chunks", "PNG files use a chunk-based format. The <code>tEXt</code> chunk stores arbitrary key-value text pairs. Forensics challenges often hide flags in these chunks. <code>strings</code> will reveal them because they're plain ASCII."),
            ("Key tools", "<code>exiftool &lt;file&gt;</code> — the gold standard for metadata extraction &nbsp;·&nbsp; <code>strings &lt;image&gt;</code> for quick triage &nbsp;·&nbsp; CyberChef → 'Extract EXIF' &nbsp;·&nbsp; <code>identify -verbose &lt;image&gt;</code> (ImageMagick)"),
        ],
    },
    {
        "id": 15, "title": "15 · Magic Bytes",
        "category": "Forensics",
        "skill": "Identifying files by magic bytes / file header",
        "story": "The file extension lies. This 'PDF' is actually something else.<br><br>"
                 "<a href='/files/report.pdf' class='btn-link'>⬇ Download report.pdf</a><br><br>"
                 "Check the first bytes to identify the real format, open it correctly, and find the flag embedded as a comment.<br><br>"
                 "<b>Hint:</b> <code>xxd report.pdf | head</code> — JPEG files start with <code>FF D8 FF</code>. "
                 "JPEG comment markers are <code>FF FE</code>.",
        "flag": "FLAG{magic_bytes_dont_lie}",
        "points": 150,
        "notes": [
            ("File signatures", "Every binary file format starts with a unique sequence of bytes called its 'magic number' or file signature. The <code>file</code> command and forensic tools use these to identify true file types regardless of extension."),
            ("JPEG structure", "A JPEG starts with <code>FF D8 FF</code> and ends with <code>FF D9</code>. Between those markers, it contains segments identified by two-byte markers. The Comment segment (<code>FF FE</code>) stores arbitrary text — often used to embed metadata or, in CTF challenges, flags."),
            ("Forensic significance", "Attackers rename malware to benign extensions. Forensic investigators always verify file type by magic bytes, never extension. Tools like Autopsy, Sleuth Kit, and FTK automatically identify files by signature during disk analysis."),
            ("Key tools", "<code>file &lt;filename&gt;</code> &nbsp;·&nbsp; <code>xxd &lt;file&gt; | head</code> to inspect hex &nbsp;·&nbsp; <a href='https://en.wikipedia.org/wiki/List_of_file_signatures' target='_blank'>File Signatures reference</a> &nbsp;·&nbsp; <code>binwalk &lt;file&gt;</code> to carve embedded files"),
        ],
    },
    # 16-17: Auth
    {
        "id": 16, "title": "16 · Default Credentials",
        "category": "Auth",
        "skill": "Testing default / common credentials",
        "story": "Many systems ship with default credentials that are never changed.<br><br>"
                 "Try to log in at <a href='/default-login' class='btn-link'>/default-login</a> using common defaults.<br><br>"
                 "<b>Hint:</b> Try combinations like <code>admin/admin</code>, <code>admin/password</code>, "
                 "<code>root/root</code>, <code>admin/1234</code>",
        "flag": "FLAG{change_your_default_creds}",
        "points": 175,
        "notes": [
            ("The default credential problem", "Vendors ship network equipment, IoT devices, software platforms, and cloud services with factory-set credentials like <code>admin/admin</code> or <code>admin/password</code>. Many are never changed. This is one of the most common causes of breaches."),
            ("How widespread is this?", "The Mirai botnet (2016) — which caused major internet outages — recruited 600,000 IoT devices using only 61 default credential pairs. Shodan.io scans the internet and indexes devices still using defaults. You can find cameras, routers, and PLCs today."),
            ("CISA guidance", "CISA's Known Exploited Vulnerabilities catalog includes default credential issues. The White House National Cybersecurity Strategy explicitly calls out default passwords as a systemic risk. Many countries now ban them by law for consumer IoT devices."),
            ("Key tools", "<a href='https://www.defaultpassword.com/' target='_blank'>defaultpassword.com</a> &nbsp;·&nbsp; <a href='https://cirt.net/passwords' target='_blank'>cirt.net/passwords</a> &nbsp;·&nbsp; <code>hydra</code> for automated testing (only on systems you own) &nbsp;·&nbsp; Shodan for finding exposed devices"),
        ],
    },
    {
        "id": 17, "title": "17 · Weak Token",
        "category": "Auth",
        "skill": "Predicting / forging weak session tokens",
        "story": "This app generates 'secure' tokens based on the username and a predictable algorithm.<br><br>"
                 "Visit <a href='/token-challenge' class='btn-link'>/token-challenge</a> to get a guest token, "
                 "then figure out the pattern and forge an admin token.<br><br>"
                 "<b>Hint:</b> Look at your token carefully. It might just be <code>base64(username)</code>. "
                 "What would <code>base64('admin')</code> look like?",
        "flag": "FLAG{weak_tokens_are_predictable}",
        "points": 175,
        "notes": [
            ("What makes a token 'weak'?", "A session token is meant to be an unpredictable secret that proves who you are. A token is weak when it's derived from predictable data: username, user ID, timestamp, sequential number, or a simple encoding like Base64. An attacker who sees one token can predict or forge others."),
            ("JWT vulnerabilities", "JSON Web Tokens (JWTs) are the modern version of this challenge. JWTs use the format <code>header.payload.signature</code> all Base64-encoded. Misconfigurations include: accepting <code>alg:none</code> (no signature), using weak secrets crackable by hashcat, or trusting the <code>alg</code> field the user controls."),
            ("Secure token generation", "Proper session tokens are cryptographically random (use <code>secrets.token_hex(32)</code> in Python, never <code>random</code>), stored server-side in a session store, short-lived, and invalidated on logout. The token is a lookup key, not a data carrier."),
            ("Key tools", "<code>echo -n 'admin' | base64</code> &nbsp;·&nbsp; <a href='https://jwt.io' target='_blank'>jwt.io</a> to decode JWTs &nbsp;·&nbsp; <code>hashcat</code> to crack weak JWT secrets &nbsp;·&nbsp; Burp Suite JWT Scanner extension"),
        ],
    },
    # 18-19: Injection intro
    {
        "id": 18, "title": "18 · Command Injection",
        "category": "Injection",
        "skill": "Basic OS command injection via shell metacharacters",
        "story": "This ping tool passes user input directly to the shell.<br><br>"
                 "Visit <a href='/ping-tool' class='btn-link'>/ping-tool</a> and enter a hostname to ping.<br><br>"
                 "Instead of a hostname, try injecting an extra command using <code>;</code> or <code>&amp;&amp;</code>.<br><br>"
                 "<b>Hint:</b> Try: <code>127.0.0.1; cat /flag18.txt</code>",
        "flag": "FLAG{shell_metacharacters_execute_commands}",
        "points": 200,
        "notes": [
            ("What is command injection?", "Command injection occurs when user input is passed unsanitised to a system shell. The attacker uses shell metacharacters (<code>;</code>, <code>&amp;&amp;</code>, <code>|</code>, <code>`</code>, <code>$()</code>) to chain or inject additional OS commands that the server executes."),
            ("Shell metacharacters cheat sheet", "<code>;</code> — run next command regardless &nbsp;·&nbsp; <code>&amp;&amp;</code> — run next command if first succeeds &nbsp;·&nbsp; <code>||</code> — run next if first fails &nbsp;·&nbsp; <code>|</code> — pipe output &nbsp;·&nbsp; <code>`cmd`</code> or <code>$(cmd)</code> — command substitution"),
            ("Real-world severity", "Command injection is consistently in the OWASP Top 10 and rated Critical. A successful injection gives the attacker OS-level code execution as the web server user, enabling full system compromise, data exfiltration, and lateral movement. Never pass user input to shell functions."),
            ("Prevention", "Use language-native functions instead of shell (<code>socket.getaddrinfo()</code> instead of <code>ping</code>). If shell is required, use parameterised subprocess calls (<code>subprocess.run(['ping', '-c', '1', host])</code> — pass a list, not a string), and whitelist valid input characters."),
        ],
    },
    {
        "id": 19, "title": "19 · SQL Injection",
        "category": "Injection",
        "skill": "Classic SQL injection (OR 1=1)",
        "story": "This login form builds a SQL query using your input without sanitising it.<br><br>"
                 "Visit <a href='/sqli-login' class='btn-link'>/sqli-login</a> and bypass the password check.<br><br>"
                 "<b>Hint:</b> Username: <code>admin'--</code> &nbsp; or &nbsp; Username: <code>' OR '1'='1</code>",
        "flag": "FLAG{sql_injection_bypasses_auth}",
        "points": 200,
        "notes": [
            ("What is SQL injection?", "SQL injection (SQLi) occurs when user input is embedded directly into a SQL query. An attacker who inputs <code>'</code> (a single quote) can break out of the string context and inject arbitrary SQL. This can bypass authentication, dump entire databases, or modify/delete data."),
            ("How the bypass works", "The vulnerable query looks like: <code>SELECT * FROM users WHERE username='[input]' AND password='[input]'</code>. If you enter <code>admin'--</code> as username, the query becomes: <code>...WHERE username='admin'--' AND password='...'</code>. The <code>--</code> comments out the password check."),
            ("Impact", "SQLi has caused some of the biggest breaches in history: Heartland Payment Systems (134M cards), Sony Pictures, TalkTalk, and countless others. It's ranked #3 in OWASP Top 10. A single SQLi vulnerability can expose an entire database."),
            ("Prevention", "Always use parameterised queries / prepared statements: <code>cursor.execute('SELECT * FROM users WHERE username=?', (username,))</code>. The DB driver handles escaping automatically. ORMs like SQLAlchemy also protect you by default. Never concatenate user input into SQL strings."),
        ],
    },
    # 20: Final boss
    {
        "id": 20, "title": "20 · Final Boss: Chain It",
        "category": "Chain",
        "skill": "Multi-step: recon → decode → submit",
        "story": "The final challenge combines what you've learned.<br><br>"
                 "<b>Step 1:</b> Check <a href='/final/robots.txt' class='btn-link'>/final/robots.txt</a> for a hidden path.<br>"
                 "<b>Step 2:</b> Visit that path — you'll get a Base64-encoded clue.<br>"
                 "<b>Step 3:</b> Decode it to get the real flag endpoint.<br>"
                 "<b>Step 4:</b> Visit that endpoint with the correct <code>?key=</code> parameter.<br><br>"
                 "<b>Hint:</b> Each step is something you've already done — robots.txt, Base64, URL params.",
        "flag": "FLAG{chain_all_the_skills_together}",
        "points": 250,
        "notes": [
            ("Why chaining matters", "Real attacks are never a single trick. An adversary chains: OSINT → credential stuffing → session hijack → privilege escalation → data exfil. Defenders think in kill chains too (Lockheed Martin Cyber Kill Chain, MITRE ATT&CK). This challenge simulates that multi-step mindset."),
            ("The recon-to-exploit pipeline", "Every engagement follows the same flow: (1) Enumerate what exists, (2) Identify what's exposed, (3) Understand the mechanism, (4) Craft your input, (5) Escalate. The specific techniques change but the pipeline stays the same whether you're doing CTF, bug bounty, or a red team engagement."),
            ("Building your methodology", "As you do more CTFs and real-world assessments, you'll develop a personal methodology — a checklist of things you always try first. Robots.txt, source view, headers, cookies, and params are all standard first-pass checks before touching any web target."),
            ("Where to go next", "You've completed the Cyber Training Academy foundation track. Next steps: <a href='https://tryhackme.com' target='_blank'>TryHackMe</a> (guided rooms), <a href='https://hackthebox.com' target='_blank'>Hack The Box</a> (harder machines), <a href='https://portswigger.net/web-security' target='_blank'>PortSwigger Web Academy</a> (free, in-depth web), and the club's advanced CTF tiers."),
        ],
    },
]


# ── Modules 2-5: Network, Logs, Phishing, OT ─────────────────────────────────
# Each challenge works on a real artifact generated at build time by
# challenge_files/generate.py and served from /files/<name>.
CHALLENGES += [
    # ═══ Network Traffic Analysis ═══════════════════════════════════════════
    {
        "id": 21, "title": "21 · Cleartext Credentials",
        "category": "Traffic Analysis", "module": "network",
        "skill": "Finding credentials in unencrypted traffic",
        "story": "An operator logged into the plant HMI portal over plain HTTP. "
                 "You have the packet capture.<br><br>"
                 "Download <a href='/files/portal_capture.pcap'>portal_capture.pcap</a> and open it in "
                 "Wireshark (or use <code>tshark</code>). Two separate TCP conversations are in there. "
                 "One of them carries the operator's password in the clear.<br><br>"
                 "The password <i>is</i> the flag.",
        "flag": "FLAG{cleartext_http_leaks_creds}",
        "points": 150,
        "notes": [
            ("Why HTTP is fatal here", "HTTP has no transport encryption, so every field of every form — usernames, passwords, session cookies, API keys — travels as readable ASCII. Anyone on the path (a switch SPAN port, a compromised router, a laptop on the same Wi-Fi) reads it without any decryption at all."),
            ("Where to look first", "Filter for <code>http.request.method == \"POST\"</code>. GET requests put parameters in the URL; POSTs put them in the body. Login forms are almost always POSTs, so that one filter cuts a large capture down to the interesting packets instantly."),
            ("Real-world context", "This is still routinely found on internal networks, especially on OT and building-management kit whose web interfaces predate TLS being free. Internal does not mean private: an attacker's first move after gaining a foothold is to capture traffic and harvest exactly this."),
            ("Key tools", "Wireshark &rarr; <i>File &gt; Open</i>, then <b>Follow &gt; HTTP Stream</b> &nbsp;·&nbsp; <code>tshark -r file.pcap -Y 'http.request.method==\"POST\"'</code> &nbsp;·&nbsp; <code>tcpdump -A -r file.pcap</code> &nbsp;·&nbsp; the <code>credslayer</code> and <code>PCredz</code> tools automate this"),
        ],
    },
    {
        "id": 22, "title": "22 · Stream Reassembly",
        "category": "Traffic Analysis", "module": "network",
        "skill": "Reassembling data split across TCP segments",
        "story": "A maintenance relay handed a key to a client, but the server sent it a few bytes at a "
                 "time. Searching individual packets for it will fail — no single packet contains the "
                 "whole string.<br><br>"
                 "Download <a href='/files/relay_session.pcap'>relay_session.pcap</a>. You need TCP to "
                 "reassemble the conversation before you can read it.",
        "flag": "FLAG{follow_the_whole_stream}",
        "points": 150,
        "notes": [
            ("Why packets aren't messages", "TCP is a byte stream, not a message protocol. The sender writes bytes; the stack splits them into segments wherever it likes, based on MSS, Nagle's algorithm and timing. A single application-level string can be spread across any number of packets — so grepping packets is not the same as reading data."),
            ("Reassembly is the whole point", "Wireshark's <b>Follow TCP Stream</b> sorts segments by sequence number, drops retransmissions and concatenates the payloads, giving you what the application actually saw. This is why an analyst follows streams instead of reading the packet list."),
            ("Real-world context", "Attackers rely on this gap deliberately. Splitting a payload or a command across segments defeats naive signature matching that inspects one packet at a time — which is precisely why real IDS engines perform stream reassembly before matching."),
            ("Key tools", "Wireshark &rarr; right-click a packet &rarr; <b>Follow &gt; TCP Stream</b> &nbsp;·&nbsp; <code>tshark -r file.pcap -qz follow,tcp,ascii,0</code> &nbsp;·&nbsp; <code>tcpflow</code> writes each direction of each stream to its own file"),
        ],
    },
    {
        "id": 23, "title": "23 · DNS Exfiltration",
        "category": "Exfiltration", "module": "network",
        "skill": "Spotting and decoding data smuggled through DNS",
        "story": "A workstation on the plant network made a burst of odd DNS lookups to a domain nobody "
                 "recognises. The queries never resolve to anything useful — the <i>names themselves</i> "
                 "are the message.<br><br>"
                 "Download <a href='/files/dns_traffic.pcap'>dns_traffic.pcap</a>. Most of the lookups are "
                 "ordinary plant hostnames. A handful are not. Pull out the suspicious subdomain labels, "
                 "put them back in order, and decode them.",
        "flag": "FLAG{dns_is_an_exfil_channel}",
        "points": 200,
        "notes": [
            ("Why DNS is the favourite channel", "DNS is almost never blocked outbound, is rarely inspected as deeply as HTTP, and every host is expected to make constant queries. A client that cannot reach the internet directly can still usually get a name resolved — and a resolved name means an attacker-controlled server received whatever was in it."),
            ("What the pattern looks like", "Long random-looking labels, high query volume to one domain, unique names every single time (so nothing ever hits cache), and queries with no matching user activity. Here the data is hex-encoded in the leftmost label and the next label is a sequence counter — the counter exists because UDP can reorder, so the receiver needs to reassemble."),
            ("Real-world context", "This is a standard C2 and exfiltration technique: <code>iodine</code> and <code>dnscat2</code> build full tunnels this way, and it was how the SolarWinds implant beaconed. Defenders hunt it with entropy scoring on query names, counts of unique subdomains per domain, and query-length baselines."),
            ("Key tools", "<code>tshark -r file.pcap -T fields -e dns.qry.name</code> &nbsp;·&nbsp; Wireshark &rarr; <i>Statistics &gt; DNS</i> &nbsp;·&nbsp; <code>xxd -r -p</code> to un-hex &nbsp;·&nbsp; CyberChef &rarr; 'From Hex'"),
        ],
    },
    {
        "id": 24, "title": "24 · Scan Signatures",
        "category": "Network Recon", "module": "network",
        "skill": "Recognising a port scan and what the attacker found",
        "story": "The IDS flagged a host as 'scanning'. Confirm it from the capture, then work out what the "
                 "attacker got.<br><br>"
                 "Download <a href='/files/scan_capture.pcap'>scan_capture.pcap</a>. One host sprays SYNs "
                 "across a list of ports; almost all are refused. Find the one port that <i>accepted</i> "
                 "the connection — the attacker came back to it, and the service introduced itself.",
        "flag": "FLAG{banner_grab_after_the_scan}",
        "points": 175,
        "notes": [
            ("How a SYN scan looks on the wire", "The scanner sends a SYN to each port and never completes the handshake. A <b>RST/ACK</b> back means closed; a <b>SYN/ACK</b> means open. One source IP, one destination, many destination ports, in rapid succession, with no data transferred is the signature — and it's why this is also called a half-open scan."),
            ("Open ports are the lead, banners are the prize", "Knowing a port is open is worth little; knowing <i>what is listening</i> is worth a lot. Many services announce their name and version on connect. That banner tells an attacker exactly which exploit to reach for, which is why banner grabbing immediately follows a scan."),
            ("Real-world context", "Everything internet-facing is scanned continuously — Shodan and Censys scan the whole IPv4 space on a schedule. On an internal network a scan is a much stronger signal: legitimate hosts don't enumerate their neighbours' ports, so this is often the first observable step of an intrusion."),
            ("Key tools", "<code>tshark -r f.pcap -Y 'tcp.flags.syn==1 &amp;&amp; tcp.flags.ack==1'</code> finds open ports &nbsp;·&nbsp; Wireshark &rarr; <i>Statistics &gt; Conversations</i> &nbsp;·&nbsp; <code>nmap -sS</code> generates this pattern &nbsp;·&nbsp; <code>nc</code> or <code>telnet</code> to grab a banner by hand"),
        ],
    },

    # ═══ Log Analysis & Detection ═══════════════════════════════════════════
    {
        "id": 25, "title": "25 · Brute Force in the Logs",
        "category": "Authentication Logs", "module": "logs",
        "skill": "Finding the successful login inside a brute-force attack",
        "story": "A jump host was hammered with SSH login attempts overnight. Most failed. "
                 "<b>One did not.</b><br><br>"
                 "Download <a href='/files/auth.log'>auth.log</a>. Find the account the attacker "
                 "successfully logged into, then read the session marker logged right after it.<br><br>"
                 "The hard part isn't the volume — it's that the success looks exactly like the failures "
                 "unless you filter for it.",
        "flag": "FLAG{one_success_among_the_failures}",
        "points": 150,
        "notes": [
            ("Failures are noise, the success is the incident", "A hundred failed logins is an attack <i>attempt</i>, and on its own it is routine background noise on anything reachable. A single <code>Accepted password</code> from the same source turns it into a <b>breach</b>. Triage means finding the state change, not counting the noise."),
            ("How to cut it down", "Separate by outcome and by source. <code>grep 'Failed password'</code> establishes the attack and its source IP; <code>grep 'Accepted'</code> for that same IP finds the compromise. Then pivot: once you have the account, every later log line mentioning it is in scope."),
            ("Real-world context", "This is the classic SSH story for any host with password auth on a public IP. The defences are well understood and cheap: key-only authentication, <code>fail2ban</code>, rate limiting, and alerting specifically on <i>success following repeated failure</i> — which is the detection rule this challenge teaches."),
            ("Key tools", "<code>grep</code>, <code>awk</code>, <code>sort | uniq -c | sort -rn</code> to rank source IPs &nbsp;·&nbsp; <code>lnav</code> for interactive log browsing &nbsp;·&nbsp; in a SIEM this is a correlation rule: N failures then 1 success from one source"),
        ],
    },
    {
        "id": 26, "title": "26 · Reading Status Codes",
        "category": "Web Logs", "module": "logs",
        "skill": "Finding the request that worked in a web access log",
        "story": "Someone ran a directory scanner against the plant portal. Almost every request got a "
                 "<code>404</code> — but not every one.<br><br>"
                 "Download <a href='/files/access.log'>access.log</a>. Find the scanner's single "
                 "<code>200</code> response. That one request found something it shouldn't have, and the "
                 "flag is in it.",
        "flag": "FLAG{read_the_status_codes}",
        "points": 150,
        "notes": [
            ("The status code is the verdict", "In a scan log the path tells you what was <i>tried</i>; the status code tells you what <i>exists</i>. Hundreds of 404s are a scanner finding nothing. A 200 among them is a real file — and a 403 is arguably more interesting still, because it means the path exists but is protected."),
            ("Reading the combined log format", "Fields are: client IP, identd, user, timestamp, request line, <b>status</b>, bytes, referrer, user-agent. The status is field 9 in <code>awk</code> terms, which makes <code>awk '$9==200'</code> the whole trick. The user-agent is your other lead — real scanners rarely bother to disguise it."),
            ("Real-world context", "Every public web server sees this traffic constantly. The job is separating background scanning from a scan that <i>succeeded</i>. Backup files, <code>.git</code> directories, <code>.env</code> files and stale admin panels are the usual finds, and each one leaks credentials or source code."),
            ("Key tools", "<code>awk '$9==200' access.log</code> &nbsp;·&nbsp; <code>awk '{print $9}' access.log | sort | uniq -c</code> for a status breakdown &nbsp;·&nbsp; <code>goaccess</code> for a live report &nbsp;·&nbsp; <code>gobuster</code>/<code>ffuf</code> are what generate this pattern"),
        ],
    },
    {
        "id": 27, "title": "27 · Impossible Travel",
        "category": "Authentication Logs", "module": "logs",
        "skill": "Detecting account compromise from session geography",
        "story": "A VPN session log looks normal at a glance — everyone connecting from the usual places. "
                 "But one account authenticated from two locations that no human could travel between in "
                 "the time available.<br><br>"
                 "Download <a href='/files/vpn_sessions.log'>vpn_sessions.log</a>, find that account, and "
                 "read the note logged on its anomalous session.",
        "flag": "FLAG{two_countries_one_minute}",
        "points": 175,
        "notes": [
            ("Why this detection works", "Credentials can be stolen and replayed from anywhere, but a person occupies one place at a time. Two successful authentications for one identity, far enough apart that the travel is physically impossible in the elapsed time, means more than one party is using that identity. It needs no malware signature and no payload — just geometry."),
            ("What to compute", "Group by user, then look for a geo or ASN change between consecutive successful authentications and divide distance by elapsed time. Here one account appears in two countries 48 seconds apart. Watch for the benign explanations too: VPNs, mobile carrier CGNAT, and cloud-hosted mail clients all produce false positives."),
            ("Real-world context", "'Impossible travel' is a built-in detection in Entra ID Identity Protection, Okta ThreatInsight and most SIEMs, and it is one of the highest-fidelity signals available for credential theft. It is also why the follow-on action matters: note the privilege-escalation request logged moments later."),
            ("Key tools", "<code>awk -F, '{print $2, $4}' | sort -u</code> to find accounts with more than one geo &nbsp;·&nbsp; MaxMind GeoIP for IP&rarr;location &nbsp;·&nbsp; in a SIEM: a geo-velocity or 'atypical travel' rule"),
        ],
    },
    {
        "id": 28, "title": "28 · The Log That Remembers",
        "category": "Anti-Forensics", "module": "logs",
        "skill": "Recovering evidence an attacker tried to destroy",
        "story": "An attacker cleared the audit trail on their way out. The live log starts suspiciously "
                 "late and the interesting hours are simply gone.<br><br>"
                 "But logs rotate. Download both <a href='/files/plant_syslog.log'>plant_syslog.log</a> and "
                 "<a href='/files/plant_syslog.log.1'>plant_syslog.log.1</a>. What was wiped from the live "
                 "file is still sitting in the rotated copy, including the marker written just before the "
                 "clear.",
        "flag": "FLAG{rotated_logs_remember}",
        "points": 200,
        "notes": [
            ("Clearing logs is itself evidence", "An empty or truncated log is not the absence of an incident — it <i>is</i> the incident. A gap where there should be entries, a timestamp sequence that jumps, or an audit daemon reporting its own rotation are all signals. Attackers clear logs precisely because logs are the record, which makes the clearing the loudest thing they do."),
            ("Why copies survive", "Log data exists in more places than the file being tailed: rotated and compressed archives (<code>.log.1</code>, <code>.gz</code>), the systemd journal, a remote syslog collector, SIEM ingestion, and unlinked file handles still held by a running process. Destroying one copy rarely destroys them all — which is the entire argument for shipping logs off-host in real time."),
            ("Real-world context", "Clearing the Windows Event Log is MITRE ATT&CK T1070.001 — <i>Indicator Removal</i>. Mature environments forward logs to a write-only collector the moment they're written, so an attacker with root on the host still cannot reach the authoritative copy. That design decision is what turns this technique from effective into noisy."),
            ("Key tools", "<code>ls -la /var/log/</code> to spot rotated files &nbsp;·&nbsp; <code>zgrep</code> to search compressed archives &nbsp;·&nbsp; <code>journalctl --verify</code> &nbsp;·&nbsp; <code>lsof +L1</code> finds deleted-but-open files &nbsp;·&nbsp; filesystem timeline tools (<code>fls</code>, <code>mactime</code>)"),
        ],
    },

    # ═══ Phishing & Email Forensics ═════════════════════════════════════════
    {
        "id": 29, "title": "29 · Following the Hops",
        "category": "Email Headers", "module": "phishing",
        "skill": "Tracing an email's true origin through Received headers",
        "story": "A convincing 'IT Helpdesk' email asks an operator to renew a VPN certificate. The "
                 "<code>From:</code> address looks plausible. The <code>Received:</code> headers tell a "
                 "different story.<br><br>"
                 "Download <a href='/files/phish_01.eml'>phish_01.eml</a> and read the hop chain from the "
                 "bottom up to find where the message really entered. That originating relay added a note "
                 "of its own.",
        "flag": "FLAG{received_headers_dont_lie}",
        "points": 150,
        "notes": [
            ("Read Received headers bottom-up", "Each mail server <i>prepends</i> its own <code>Received:</code> line, so the stack reads newest-at-the-top. The <b>bottom-most</b> Received header is the earliest hop — the closest thing you have to the true origin. Working upward traces the delivery path hop by hop."),
            ("What can and cannot be trusted", "<code>From:</code>, <code>Reply-To:</code> and the display name are free text the sender chooses — they prove nothing. Received headers added by <i>your own</i> infrastructure are trustworthy; ones added before the message reached you can be forged. So trust narrows as you read downward, and the handoff into your own perimeter is the key line."),
            ("Real-world context", "This is the first step of nearly every phishing triage. Mismatches between the claimed sender domain and the originating infrastructure, a <code>Message-ID</code> whose domain doesn't match the From, and a sending country inconsistent with the supposed sender are all standard findings in a real report."),
            ("Key tools", "Any mail client's 'Show Original' / 'View Source' &nbsp;·&nbsp; Google's Message Header Analyzer &nbsp;·&nbsp; MXToolbox Header Analyzer &nbsp;·&nbsp; <code>python3 -c 'import email; ...'</code> &nbsp;·&nbsp; <code>grep -i '^received'</code>"),
        ],
    },
    {
        "id": 30, "title": "30 · When Everything Fails",
        "category": "Email Headers", "module": "phishing",
        "skill": "Reading SPF, DKIM and DMARC results",
        "story": "A 'Payroll Services' email claims to come from <code>contoso.com</code> and wants a direct "
                 "deposit form signed. The receiving mail server already checked whether that claim is "
                 "true, and wrote the answer in the headers.<br><br>"
                 "Download <a href='/files/phish_02.eml'>phish_02.eml</a> and read the "
                 "<code>Authentication-Results</code> header. All three checks failed — and the auditing "
                 "note alongside them is the flag.",
        "flag": "FLAG{spf_dkim_dmarc_all_failed}",
        "points": 175,
        "notes": [
            ("What the three checks actually do", "<b>SPF</b> asks whether the sending IP is authorised to send for the envelope domain. <b>DKIM</b> verifies a cryptographic signature over the message, proving it wasn't altered and really came from the signing domain. <b>DMARC</b> ties them together: it requires SPF or DKIM to pass <i>and align</i> with the visible <code>From:</code> domain, and publishes what to do on failure."),
            ("Why alignment is the crux", "An attacker can trivially pass SPF for a domain they own — <code>evil.com</code> can publish any SPF record it likes. What they cannot do is pass an <i>aligned</i> check for <code>contoso.com</code> without controlling its DNS or signing key. That is why <code>dmarc=fail</code> on a message claiming a real organisation is close to conclusive."),
            ("Real-world context", "A <code>p=reject</code> DMARC policy means the owner has explicitly asked receivers to refuse failures — so a failing message that still landed in a mailbox points at a gap in the receiving side's enforcement. Treating these headers as the first filter is what keeps domain-spoofed phishing out of inboxes at scale."),
            ("Key tools", "<code>grep -iA5 'authentication-results'</code> &nbsp;·&nbsp; <code>dig TXT _dmarc.domain.com</code> and <code>dig TXT domain.com</code> to read the published policy &nbsp;·&nbsp; MXToolbox SPF/DMARC checkers &nbsp;·&nbsp; DMARC aggregate (RUA) reports"),
        ],
    },
    {
        "id": 31, "title": "31 · Hover Before You Click",
        "category": "Social Engineering", "module": "phishing",
        "skill": "Separating link text from link destination",
        "story": "A 'Microsoft 365' notice says three messages are in quarantine. It even shows a genuine "
                 "<code>login.microsoftonline.com</code> URL as reassurance.<br><br>"
                 "Download <a href='/files/phish_03.eml'>phish_03.eml</a> and look at the raw HTML. One "
                 "link displays one thing and points somewhere else entirely. The real destination carries "
                 "the flag.",
        "flag": "FLAG{hover_before_you_click}",
        "points": 150,
        "notes": [
            ("Anchor text is not the destination", "In HTML, <code>&lt;a href=\"X\"&gt;Y&lt;/a&gt;</code> displays <b>Y</b> but navigates to <b>X</b>. Nothing requires them to match, so a link can display a perfect real URL and lead anywhere. This is the single most-used deception in phishing because it defeats 'just look at the link' advice."),
            ("The decoy pattern", "Note the structure here: one <i>genuine</i> Microsoft link is included alongside the malicious one. Real links raise the message's credibility and help it past reputation filters, while the payload hides behind innocuous display text like 'Review messages'. Always enumerate <i>every</i> href, not just the obvious one."),
            ("Real-world context", "The same trick extends to homoglyph domains (<code>micr0soft.com</code>, Cyrillic lookalikes), deeply nested subdomains that push the real domain off the end of a mobile address bar, open redirects on legitimate sites, and URL shorteners. Checking the <i>registrable</i> domain — the last two labels before the TLD — is the habit that survives all of them."),
            ("Key tools", "Hover and read the status bar; long-press on mobile &nbsp;·&nbsp; <code>grep -o 'href=\"[^\"]*\"'</code> on the raw source &nbsp;·&nbsp; VirusTotal and urlscan.io for safe detonation &nbsp;·&nbsp; CyberChef 'Defang URL' before sharing an IOC"),
        ],
    },
    {
        "id": 32, "title": "32 · Decoding the Attachment",
        "category": "Malware Delivery", "module": "phishing",
        "skill": "Extracting and decoding a MIME attachment safely",
        "story": "An 'overdue invoice' email carries an attachment. Note the filename carefully — it ends in "
                 "<code>.pdf.bat</code>, which is not a PDF at all.<br><br>"
                 "Download <a href='/files/phish_04.eml'>phish_04.eml</a>. The attachment is base64-encoded "
                 "inside the message. Decode it <b>without running it</b> and read the marker in the script.",
        "flag": "FLAG{attachments_decode_to_payloads}",
        "points": 200,
        "notes": [
            ("How MIME carries files", "Email is 7-bit ASCII by design, so binaries are base64-encoded into a <code>multipart/mixed</code> body with boundary markers between parts. An attachment is therefore just text in the message source — which means you can extract and inspect it with no risk of execution, as long as you decode rather than open."),
            ("The double extension", "Windows hides known extensions by default, so <code>invoice_8871.pdf.bat</code> displays as <code>invoice_8871.pdf</code> with a PDF-looking icon. The user believes they are opening a document and instead run a batch script. The same trick appears with <code>.pdf.exe</code>, <code>.doc.js</code>, <code>.xlsx.lnk</code>, and with right-to-left override characters to reverse the visible extension."),
            ("Real-world context", "Analysts detonate attachments only in isolated sandboxes; static extraction first is the standard discipline. Here the payload is a stub invoking <code>powershell -nop -w hidden -enc</code> — hidden-window, encoded-command PowerShell is one of the most reliable malicious indicators on Windows, and the reason script-block logging exists."),
            ("Key tools", "<code>python3 -c 'import email; ...'</code> or the <code>email</code> module's <code>walk()</code> &nbsp;·&nbsp; <code>munpack</code> &nbsp;·&nbsp; <code>base64 -d</code> &nbsp;·&nbsp; <code>oletools</code> (<code>olevba</code>) for Office macros &nbsp;·&nbsp; <b>never</b> double-click; use a VM with no network"),
        ],
    },
]

CHALLENGES += [
    # ═══ Networking 101 ═════════════════════════════════════════════════════
    {
        "id": 33, "title": "33 · Subnet & Broadcast",
        "category": "Addressing", "module": "networking",
        "skill": "Finding the network and broadcast address of a subnet",
        "story": "A workstation is configured as <code>10.0.5.37/24</code>.<br><br>"
                 "Every IPv4 subnet reserves two addresses that can't be assigned to a host: the "
                 "<b>network address</b> (all host bits 0) and the <b>broadcast address</b> (all host bits 1). "
                 "A <code>/24</code> means the first 24 bits are the network and the last 8 are the host.<br><br>"
                 "What is the <b>broadcast address</b> of this subnet?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{bcast_a_b_c_d}</code> — the broadcast IP with dots replaced by underscores.<br>"
                 "<b>Hint:</b> With a /24, the first three octets stay put and the last octet goes to its maximum (255).",
        "flag": "FLAG{bcast_10_0_5_255}",
        "points": 75,
        "notes": [
            ("Network, hosts, broadcast", "A subnet splits an address into a network part and a host part at the prefix length (the <code>/24</code>). The lowest address in the range (host bits all 0) names the network itself; the highest (host bits all 1) is the broadcast, which reaches every host at once. Everything in between is assignable."),
            ("Reading the /24", "<code>/24</code> = 24 network bits = the first three octets (<code>10.0.5</code>) are fixed. The remaining 8 bits are the host part, so the range is <code>10.0.5.0</code> – <code>10.0.5.255</code>: network <code>10.0.5.0</code>, broadcast <code>10.0.5.255</code>, usable <code>.1</code>–<code>.254</code>."),
            ("Why it matters", "Mis-reading a prefix is the root of a huge share of connectivity faults: a host with the wrong mask miscalculates which addresses are 'local' and sends them to the wrong place. Network/broadcast math is the foundation the rest of this track and all of troubleshooting builds on."),
            ("Key tools", "<code>ipcalc 10.0.5.37/24</code> &nbsp;·&nbsp; <code>sipcalc</code> &nbsp;·&nbsp; Python: <code>import ipaddress; ipaddress.ip_interface('10.0.5.37/24').network.broadcast_address</code> &nbsp;·&nbsp; or just count the bits by hand"),
        ],
    },
    {
        "id": 34, "title": "34 · CIDR Host Math",
        "category": "Addressing", "module": "networking",
        "skill": "Counting usable hosts in a CIDR block",
        "story": "Your team is handed the block <code>192.168.40.0/27</code> for a new VLAN.<br><br>"
                 "The prefix length tells you how many host bits are left: a <code>/27</code> leaves "
                 "<code>32 − 27 = 5</code> host bits. The total number of addresses is <code>2^(host bits)</code>, "
                 "but two of them (network and broadcast) are never assignable to a device.<br><br>"
                 "How many <b>usable host addresses</b> does a <code>/27</code> provide?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{N_usable_hosts}</code> — replace N with the number.",
        "flag": "FLAG{30_usable_hosts}",
        "points": 100,
        "notes": [
            ("The formula", "Usable hosts = <code>2^(32 − prefix) − 2</code>. The <code>− 2</code> removes the network and broadcast addresses. A <code>/27</code> → <code>2^5 − 2 = 32 − 2 = 30</code>. Memorise the common ones: /24→254, /25→126, /26→62, /27→30, /28→14, /29→6, /30→2."),
            ("Why subnets get carved this way", "Smaller subnets waste fewer addresses and shrink broadcast domains (less noise, smaller blast radius for a misconfiguration). A point-to-point link only needs a <code>/30</code> (2 hosts); a /27 comfortably fits a rack or a small VLAN. Right-sizing is a security and a performance decision."),
            ("The off-by-one trap", "People forget the <code>− 2</code> and provision for 32 devices in a /27, then run out at 30. The broadcast and network addresses are real and reserved — DHCP scopes must exclude them, which is why a scope is defined as <code>.1</code>–<code>.30</code>, not <code>.0</code>–<code>.31</code>."),
            ("Key tools", "<code>ipcalc 192.168.40.0/27</code> prints usable range and count &nbsp;·&nbsp; Python: <code>ipaddress.ip_network('192.168.40.0/27').num_addresses - 2</code> &nbsp;·&nbsp; any subnet cheat-sheet / the 'subnet ruler'"),
        ],
    },
    {
        "id": 35, "title": "35 · Public vs Private",
        "category": "Addressing", "module": "networking",
        "skill": "Recognising RFC 1918 private address ranges",
        "story": "A host is talking to these five IP addresses:<br><br>"
                 "<code class='block-code'>10.4.2.9\n172.16.30.1\n192.168.100.5\n203.0.113.10\n169.254.8.8</code><br>"
                 "Four of them are on private or link-local ranges that never route across the public internet "
                 "(RFC 1918: <code>10.0.0.0/8</code>, <code>172.16.0.0/12</code>, <code>192.168.0.0/16</code>; "
                 "link-local <code>169.254.0.0/16</code>). Exactly one is a <b>public, internet-routable</b> address.<br><br>"
                 "Which address is the public one?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{public_a_b_c_d}</code> — the public IP with dots as underscores.",
        "flag": "FLAG{public_203_0_113_10}",
        "points": 100,
        "notes": [
            ("The RFC 1918 ranges", "Three blocks are reserved for private use and are never routed on the internet: <code>10.0.0.0/8</code>, <code>172.16.0.0/12</code> (that's <code>172.16</code>–<code>172.31</code>, not all of 172), and <code>192.168.0.0/16</code>. Add link-local <code>169.254.0.0/16</code> (self-assigned when DHCP fails) and loopback <code>127.0.0.0/8</code>. Anything else is public."),
            ("The 172 gotcha", "<code>172.16.30.1</code> is private but <code>172.32.0.1</code> would be public — the private block is only <code>172.16</code> through <code>172.31</code>. The second octet is what decides it, and it trips people constantly. <code>203.0.113.0/24</code> here is a documentation range standing in for 'a real public address'."),
            ("Why it matters", "NAT exists because private addresses can't be routed publicly — many hosts share one public IP outbound. In an incident, separating internal (RFC 1918) peers from external (public) ones is the first cut you make: traffic to a public IP is egress and may be exfiltration or C2; traffic between private IPs is lateral movement."),
            ("Key tools", "Python: <code>ipaddress.ip_address('203.0.113.10').is_private</code> &nbsp;·&nbsp; <code>ipcalc</code> &nbsp;·&nbsp; whois / RIR lookups for ownership of a public IP &nbsp;·&nbsp; memorise the four private blocks — it's the fastest check you'll make all day"),
        ],
    },
    {
        "id": 36, "title": "36 · Know Your Ports",
        "category": "Protocols", "module": "networking",
        "skill": "Mapping listening ports to well-known services",
        "story": "You run <code>ss -tlnp</code> on a server and see what's listening:<br><br>"
                 "<code class='block-code'>State   Local Address:Port   Process\nLISTEN  0.0.0.0:22           sshd\nLISTEN  0.0.0.0:80           nginx\nLISTEN  0.0.0.0:443          nginx\nLISTEN  0.0.0.0:3389         xrdp</code><br>"
                 "Three of these are expected on a web host. One is a <b>remote-desktop</b> service that should "
                 "almost never be exposed on <code>0.0.0.0</code> (all interfaces), and it's listening on its "
                 "well-known port.<br><br>"
                 "Name that service and its port.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{service_exposed_on_PORT}</code> — e.g. the service name, lowercase, then the port number.",
        "flag": "FLAG{rdp_exposed_on_3389}",
        "points": 100,
        "notes": [
            ("Well-known ports", "Ports 0–1023 are 'well-known' and map to standard services: 22 SSH, 25 SMTP, 53 DNS, 80 HTTP, 443 HTTPS, 445 SMB, 3306 MySQL, 3389 RDP, 5432 Postgres, 8080 HTTP-alt. Knowing the top ~20 by heart lets you read a scan or a listener dump at a glance."),
            ("Reading ss / netstat", "<code>ss -tlnp</code> = TCP (<code>t</code>), listening (<code>l</code>), numeric (<code>n</code>), with process (<code>p</code>). <code>0.0.0.0:3389</code> means RDP is bound to <i>every</i> interface, including any public one — versus <code>127.0.0.1:3389</code>, which would only accept local connections. The bind address matters as much as the port."),
            ("Why RDP on 3389 is dangerous", "Exposed RDP is one of the most common ransomware entry points: it's brute-forceable, and unpatched versions have had wormable RCEs (BlueKeep, CVE-2019-0708). Remote desktop belongs behind a VPN or a bastion, never directly on the internet. The same logic applies to SMB/445 and database ports."),
            ("Key tools", "<code>ss -tlnp</code> / <code>netstat -tlnp</code> locally &nbsp;·&nbsp; <code>nmap -sV</code> remotely to map ports to service+version &nbsp;·&nbsp; <code>/etc/services</code> lists the standard assignments &nbsp;·&nbsp; Shodan to see what you're exposing publicly"),
        ],
    },
    {
        "id": 37, "title": "37 · Follow the Route",
        "category": "Routing", "module": "networking",
        "skill": "Identifying the default gateway from a routing table",
        "story": "Here is a host's routing table from <code>ip route</code>:<br><br>"
                 "<code class='block-code'>default via 192.168.1.1 dev eth0 proto dhcp metric 100\n192.168.1.0/24 dev eth0 proto kernel scope link src 192.168.1.42\n10.8.0.0/24 dev tun0 scope link</code><br>"
                 "When this host sends a packet to an address that matches none of the specific routes "
                 "(say, <code>8.8.8.8</code> on the internet), it uses the <b>default route</b>. The packet is "
                 "handed to the gateway on that line.<br><br>"
                 "What is this host's <b>default gateway</b>?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{gateway_a_b_c_d}</code> — the gateway IP with dots as underscores.",
        "flag": "FLAG{gateway_192_168_1_1}",
        "points": 100,
        "notes": [
            ("How routing picks a line", "A host matches a destination against its routing table using the <i>longest prefix</i> that fits. If nothing specific matches, it falls to the <code>default</code> route (<code>0.0.0.0/0</code>) and sends the packet to the gateway named after <code>via</code>. No default route = no path off the local subnet."),
            ("Reading the table", "<code>default via 192.168.1.1 dev eth0</code> = send anything otherwise-unmatched to <code>192.168.1.1</code> out <code>eth0</code>. The <code>192.168.1.0/24 ... scope link</code> line is the directly-connected LAN (no gateway needed). <code>10.8.0.0/24 dev tun0</code> is a VPN route — only 10.8.0.x goes down the tunnel."),
            ("Why it matters", "The gateway is the exit door. If it's wrong, missing, or unreachable, the host can talk to its own subnet but nothing beyond it — the single most common 'internet is down' cause after DNS. In troubleshooting you'll check this line first (challenge 42 is exactly this fault)."),
            ("Key tools", "<code>ip route</code> / <code>ip r</code> (Linux) &nbsp;·&nbsp; <code>route print</code> (Windows) &nbsp;·&nbsp; <code>netstat -rn</code> (portable) &nbsp;·&nbsp; <code>ip route get 8.8.8.8</code> shows exactly which route a given destination would use"),
        ],
    },
    {
        "id": 38, "title": "38 · Name to Number",
        "category": "DNS", "module": "networking",
        "skill": "Tracing how a hostname resolves to an IP",
        "story": "A host needs to reach <code>hmi.plant.local</code>. Resolution checks <code>/etc/hosts</code> "
                 "first, then asks a DNS server. Here is what's on the box:<br><br>"
                 "<code class='block-code'># /etc/hosts\n127.0.0.1   localhost\n192.168.1.42 this-host\n\n$ dig +short hmi.plant.local\n10.10.0.53</code><br>"
                 "There is no entry for <code>hmi.plant.local</code> in <code>/etc/hosts</code>, so the lookup "
                 "falls through to DNS, which answers with an address.<br><br>"
                 "What IP does <code>hmi.plant.local</code> resolve to?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{resolves_to_a_b_c_d}</code> — the resolved IP with dots as underscores.",
        "flag": "FLAG{resolves_to_10_10_0_53}",
        "points": 125,
        "notes": [
            ("The resolution order", "On most Linux hosts the order is set by <code>/etc/nsswitch.conf</code> (<code>hosts: files dns</code>): check the static <code>/etc/hosts</code> file first, then query DNS. A matching line in <code>/etc/hosts</code> wins outright and no DNS query is ever sent — which is how hosts-file hijacking and ad-blocking both work."),
            ("Reading dig", "<code>dig +short name</code> prints just the answer (the A record). Full <code>dig</code> output has an ANSWER section with the record and its TTL. Here <code>/etc/hosts</code> has no <code>hmi.plant.local</code> line, so the system resolver queried DNS and got <code>10.10.0.53</code>."),
            ("Why it matters", "Most 'the site is down' reports are actually name-resolution failures, not connectivity ones — the next track proves it by pinging an IP directly (challenge 40). Knowing whether an answer came from <code>/etc/hosts</code>, a cache, or an authoritative server tells you where to fix a wrong answer."),
            ("Key tools", "<code>dig name</code> / <code>dig +short name</code> &nbsp;·&nbsp; <code>nslookup</code> &nbsp;·&nbsp; <code>host name</code> &nbsp;·&nbsp; <code>getent hosts name</code> (respects nsswitch order, unlike dig) &nbsp;·&nbsp; <code>resolvectl status</code> for the configured servers"),
        ],
    },
    # ═══ Troubleshooting 101 ════════════════════════════════════════════════
    {
        "id": 39, "title": "39 · No Carrier",
        "category": "Physical Layer", "module": "troubleshooting",
        "skill": "Recognising a Layer 1 (physical link) failure",
        "story": "A user can't reach anything. You check the interface with <code>ip link</code>:<br><br>"
                 "<code class='block-code'>2: eth0: &lt;NO-CARRIER,BROADCAST,MULTICAST,UP&gt; mtu 1500 qdisc fq_codel state DOWN\n    link/ether a4:bb:6d:1f:22:0e brd ff:ff:ff:ff:ff:ff</code><br>"
                 "The config is administratively <code>UP</code>, but notice the flags and the <code>state</code>. "
                 "The interface is enabled, yet it isn't seeing a signal on the wire.<br><br>"
                 "This is a physical-layer (Layer 1) fault. <b>Which interface</b> is the one that's down?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{down_interface_NAME}</code> — replace NAME with the interface name.",
        "flag": "FLAG{down_interface_eth0}",
        "points": 100,
        "notes": [
            ("NO-CARRIER means Layer 1", "<code>NO-CARRIER</code> plus <code>state DOWN</code> while the interface is admin-<code>UP</code> means the NIC is enabled but detects no link signal — nothing electrically/optically on the other end. That's the physical layer (Layer 1): unplugged or faulty cable, dead switch port, powered-off switch, or a bad transceiver."),
            ("Start at the bottom", "Troubleshoot OSI bottom-up: if Layer 1 is down, everything above it (IP, DNS, the application) will fail too, and chasing those is wasted effort. <code>NO-CARRIER</code> is the one unambiguous 'stop and check the cable' signal — no amount of IP reconfiguration fixes it."),
            ("Admin up vs operationally up", "An interface has two states: administrative (did someone <code>ip link set up</code> it?) and operational (is there link?). <code>UP</code> in the flags is administrative; <code>state DOWN</code> / <code>NO-CARRIER</code> is operational. Both must be up to pass traffic. <code>LOWER_UP</code> in the flags is the good sign you want to see."),
            ("Key tools", "<code>ip link</code> / <code>ip -s link</code> for error counters &nbsp;·&nbsp; <code>ethtool eth0</code> shows link detected / speed / duplex &nbsp;·&nbsp; the physical link LED on the NIC and switch &nbsp;·&nbsp; swap the cable/port as the fastest test"),
        ],
    },
    {
        "id": 40, "title": "40 · It Pings by IP but Not by Name",
        "category": "DNS", "module": "troubleshooting",
        "skill": "Isolating a DNS failure from a connectivity failure",
        "story": "A user says 'the internet is down.' You test:<br><br>"
                 "<code class='block-code'>$ ping -c1 8.8.8.8\n64 bytes from 8.8.8.8: icmp_seq=1 ttl=117 time=12.3 ms\n\n$ ping -c1 google.com\nping: google.com: Name or service not known</code><br>"
                 "Pinging the <b>IP</b> works perfectly, but pinging the <b>name</b> fails before a single packet "
                 "leaves. Connectivity is fine; something between 'name' and 'number' is broken.<br><br>"
                 "This is a DNS (name-resolution) failure. <b>Which name</b> failed to resolve?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{failed_name_a_b_c}</code> — the hostname with dots replaced by underscores.",
        "flag": "FLAG{failed_name_google_com}",
        "points": 125,
        "notes": [
            ("The classic split test", "Ping an IP, then ping a name. IP works + name fails = the network path is fine and the problem is name resolution (DNS). Both fail = a connectivity/routing/Layer-1 problem. This one test instantly tells you which half of the stack to investigate, and it's the first thing to reach for on any 'it's down' report."),
            ("Why it fails before sending", "<code>Name or service not known</code> is the resolver giving up — the host never got an IP to send to, so no packet was ever transmitted. Causes: no/unreachable DNS server in <code>/etc/resolv.conf</code>, a broken <code>systemd-resolved</code>, a bad <code>search</code> domain, or the record genuinely not existing."),
            ("Don't be fooled by the complaint", "Users report the symptom ('internet down'), not the cause. The web browser fails identically whether it's DNS, routing, or a dead link — only your tests separate them. Resisting the urge to 'just reboot' and running the split test first is what makes troubleshooting fast."),
            ("Key tools", "<code>ping IP</code> vs <code>ping name</code> &nbsp;·&nbsp; <code>dig google.com</code> / <code>nslookup</code> to test DNS directly &nbsp;·&nbsp; <code>cat /etc/resolv.conf</code> for the configured server &nbsp;·&nbsp; <code>resolvectl status</code> &nbsp;·&nbsp; <code>dig @8.8.8.8 google.com</code> to test a known-good server"),
        ],
    },
    {
        "id": 41, "title": "41 · Wrong Mask",
        "category": "Addressing", "module": "troubleshooting",
        "skill": "Spotting a subnet-mask misconfiguration",
        "story": "A new host can reach some machines on its LAN but not others, seemingly at random. The gateway "
                 "is <code>192.168.1.1</code> and the rest of the LAN uses a <code>/24</code>. Here's the host:<br><br>"
                 "<code class='block-code'>$ ip addr show eth0\n    inet 192.168.1.50/16 brd 192.168.255.255 scope global eth0\n\n$ ip route\ndefault via 192.168.1.1 dev eth0</code><br>"
                 "Compare the host's prefix to the rest of the LAN's. The host believes a far larger range is "
                 "'directly connected' than actually is, so for some destinations it ARPs instead of routing "
                 "through the gateway — and those fail.<br><br>"
                 "The subnet mask is wrong. <b>What prefix length</b> is the host incorrectly set to?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{bad_prefix_NN}</code> — replace NN with the wrong prefix number (no slash).",
        "flag": "FLAG{bad_prefix_16}",
        "points": 125,
        "notes": [
            ("Why a wrong mask is so sneaky", "The host is <code>/16</code> but the LAN is <code>/24</code>. The host therefore thinks everything in <code>192.168.0.0/16</code> is local and tries to ARP for it directly instead of sending via the gateway. Hosts that happen to be in <code>192.168.1.x</code> still work; hosts in other <code>192.168.x.x</code> subnets fail — hence the 'works for some, not others' pattern."),
            ("Masks must agree on a segment", "Every host on the same Layer-2 segment must share the same subnet definition. A mismatched mask breaks the shared assumption about who is local vs. remote, and the failures are asymmetric and confusing. When connectivity is partial and inconsistent, suspect the mask before almost anything else."),
            ("How it happens", "Fat-fingering <code>/16</code> for <code>/24</code>, a DHCP scope handing out the wrong mask, or copying a config from a differently-sized network. The fix is to set the correct prefix (<code>ip addr … /24</code>) and confirm it matches the gateway and peers."),
            ("Key tools", "<code>ip addr</code> / <code>ifconfig</code> to read the prefix &nbsp;·&nbsp; compare against the gateway and a known-good peer &nbsp;·&nbsp; <code>ipcalc</code> to see what range a mask implies &nbsp;·&nbsp; <code>arp -n</code> to see which hosts it's trying to reach directly"),
        ],
    },
    {
        "id": 42, "title": "42 · The Road Ends Here",
        "category": "Routing", "module": "troubleshooting",
        "skill": "Diagnosing a missing default route",
        "story": "A server reaches everything on its own subnet but can't reach the internet at all. DNS is fine, "
                 "the link is up. You check the routing table:<br><br>"
                 "<code class='block-code'>$ ip route\n192.168.1.0/24 dev eth0 proto kernel scope link src 192.168.1.80\n10.8.0.0/24 dev tun0 scope link</code><br>"
                 "Compare this to a healthy table (challenge 37). Something that should be the very first line is "
                 "absent, so any packet to an address outside the known subnets has nowhere to go.<br><br>"
                 "A route is missing. <b>Which route</b> is absent from the table?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{absent_route_TYPE}</code> — the keyword that should begin the missing line.",
        "flag": "FLAG{absent_route_default}",
        "points": 150,
        "notes": [
            ("No default = no off-LAN path", "There's no <code>default via …</code> line. The host knows how to reach <code>192.168.1.0/24</code> and <code>10.8.0.0/24</code> directly, but anything else (the whole internet) matches no route and is dropped with 'Network is unreachable'. Local traffic works, which is exactly why it looks like a partial outage."),
            ("The signature", "Can reach the LAN + DNS resolves + link is up, but nothing beyond the subnet → missing or wrong default route almost every time. The error on the host is <code>connect: Network is unreachable</code> (vs. a timeout, which points at the gateway being down rather than absent)."),
            ("How it happens and the fix", "A DHCP lease that didn't include a router option, a static config that forgot the gateway, or a VPN/script that deleted the default route and never restored it. Fix: <code>ip route add default via 192.168.1.1 dev eth0</code> — and find what removed it so it doesn't come back."),
            ("Key tools", "<code>ip route</code> / <code>netstat -rn</code> &nbsp;·&nbsp; <code>ip route get 8.8.8.8</code> (returns 'unreachable' when there's no default) &nbsp;·&nbsp; <code>traceroute 8.8.8.8</code> &nbsp;·&nbsp; check the DHCP router option or the static config"),
        ],
    },
    {
        "id": 43, "title": "43 · Two Hosts, One Address",
        "category": "Addressing", "module": "troubleshooting",
        "skill": "Identifying an IP address conflict",
        "story": "Connectivity to one server is intermittent — it works for a few seconds, then drops, seemingly "
                 "tied to nothing. The kernel log has the answer:<br><br>"
                 "<code class='block-code'>kernel: IPv4: martian source 192.168.1.80 from 192.168.1.80\narp_monitor: duplicate IPv4 address detected! 192.168.1.80 is\n  in use by a4:bb:6d:1f:22:0e AND 00:1c:42:9a:7b:03</code><br>"
                 "Two different MAC addresses are both claiming <code>192.168.1.80</code>. Whichever one answered "
                 "the last ARP wins, so the traffic flaps between the two machines.<br><br>"
                 "This is an IP address conflict. <b>Which IP</b> is claimed by two hosts?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{conflicting_ip_a_b_c_d}</code> — the conflicted IP with dots as underscores.",
        "flag": "FLAG{conflicting_ip_192_168_1_80}",
        "points": 125,
        "notes": [
            ("One IP, two MACs", "An IP address must be unique on a segment. When two hosts claim the same one, each answers ARP for it, and switches update their forwarding to whichever replied most recently. Traffic ping-pongs between the two — the hallmark intermittent, 'works then doesn't' failure with no pattern in time."),
            ("Reading the evidence", "<code>duplicate IPv4 address detected</code> and two distinct MACs for one IP is conclusive. <code>martian source</code> (a packet whose source address makes no sense for the interface it arrived on) is a related red flag. The MAC that <i>isn't</i> the server you expected is the offender to hunt down."),
            ("How it happens", "A static IP set inside a DHCP range that then got leased to another host, two devices cloned from the same image, or a typo. Fix: find the rogue MAC (the switch's MAC-address table maps it to a port), correct that host, and reserve the address in DHCP so it can't be handed out again."),
            ("Key tools", "<code>arping -D 192.168.1.80</code> (duplicate-address detection) &nbsp;·&nbsp; <code>ip neigh</code> / <code>arp -n</code> &nbsp;·&nbsp; the switch's MAC-address-table to locate the port &nbsp;·&nbsp; the kernel/syslog messages shown above &nbsp;·&nbsp; the OUI prefix of the rogue MAC hints at the vendor"),
        ],
    },
    {
        "id": 44, "title": "44 · Blocked at the Border",
        "category": "Firewall", "module": "troubleshooting",
        "skill": "Reading a traceroute that stalls at a filtering device",
        "story": "A host can reach its gateway and resolve names, but one specific external service won't connect. "
                 "You run a traceroute toward it:<br><br>"
                 "<code class='block-code'>$ traceroute 203.0.113.10\n 1  192.168.1.1   0.4 ms   0.3 ms   0.4 ms\n 2  * * *\n 3  * * *\n 4  * * *\n ... (continues to 30 hops, all * * *)</code><br>"
                 "Hop 1 (the local gateway) answers normally. From hop 2 onward every probe times out. The path "
                 "reaches the gateway and then hits something that silently drops the traffic rather than routing "
                 "or rejecting it.<br><br>"
                 "Traffic is being silently dropped (most likely by a firewall). <b>At which hop</b> do the replies stop?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{drop_begins_hop_N}</code> — replace N with the hop number where the stars begin.",
        "flag": "FLAG{drop_begins_hop_2}",
        "points": 150,
        "notes": [
            ("Reading the stars", "<code>* * *</code> means no reply to that hop's probes. One or two hops of stars can be a router that just won't answer ICMP — normal. But <b>every</b> hop going dark immediately after your own gateway, for a destination you can't reach, points at a firewall silently dropping (DROP, not REJECT) the traffic at the border."),
            ("Drop vs reject", "A firewall that <i>rejects</i> sends back an ICMP 'administratively prohibited' and you'd see it; one that <i>drops</i> says nothing, so probes just time out — which is why the trace goes to all-stars. Silent drop is the common default on perimeter firewalls precisely so they don't advertise themselves to a scanner."),
            ("Confirming it's filtering, not down", "Cross-check: can other hosts reach that service? Does a different port work (<code>traceroute -T -p 443</code> vs ICMP)? If TCP/443 gets through but ICMP and the target port don't, it's selective filtering, not an outage. The fault may be your egress firewall or theirs — the trace stopping right after your gateway suggests yours."),
            ("Key tools", "<code>traceroute</code> / <code>tracepath</code> &nbsp;·&nbsp; <code>traceroute -T -p &lt;port&gt;</code> (TCP SYN probes, often pass where ICMP is blocked) &nbsp;·&nbsp; <code>mtr</code> for a live view &nbsp;·&nbsp; <code>nc -vz host port</code> to test the actual port &nbsp;·&nbsp; check the local firewall: <code>iptables -L</code> / <code>nft list ruleset</code>"),
        ],
    },
]


# ── Protocols & Ports + Routing & Delivery (inline-data tracks) ─────────────────
CHALLENGES += [
    {
        "id": 45, "title": "45 · Layer by Layer",
        "category": "OSI Model", "module": "protocols",
        "skill": "Placing a network event on the correct OSI layer",
        "story": "Your mentor quizzes you on the <b>OSI model</b> &mdash; the seven-layer map of "
                 "what happens to data as it crosses a network. She lists one thing that happens "
                 "at each layer:<br><br>"
                 "<code class='block-code'>L7 Application   a browser forms an HTTP GET request\nL6 Presentation  TLS encrypts the session\nL5 Session       a login session is kept open\nL4 Transport     TCP splits data into segments and adds port numbers\nL3 Network       a router picks a path using the destination IP\nL2 Data Link     a switch forwards a frame using the destination MAC\nL1 Physical      bits become electrical signals on the copper</code><br>"
                 "A switch has just forwarded a frame by looking up its <b>MAC address</b> table. "
                 "Which OSI layer did that happen at &mdash; the number <i>and</i> the layer's name?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{layer_N_layer_name}</code> &mdash; the layer number, then its "
                 "name lowercase with words joined by underscores (e.g. <code>FLAG{layer_3_network}</code>).",
        "flag": "FLAG{layer_2_data_link}",
        "points": 100,
        "notes": [
            ("The seven layers", "Top to bottom: 7 Application, 6 Presentation, 5 Session, 4 Transport, 3 Network, 2 Data Link, 1 Physical. Mnemonics: <i>All People Seem To Need Data Processing</i> (7&rarr;1) or <i>Please Do Not Throw Sausage Pizza Away</i> (1&rarr;7). Data is <b>encapsulated</b> going down the stack and <b>de-encapsulated</b> coming back up."),
            ("Addresses live at different layers", "Layer 2 forwards by <b>MAC address</b> inside a <i>frame</i> and is local to one link &mdash; a switch works here. Layer 3 forwards by <b>IP address</b> inside a <i>packet</i> and can cross networks &mdash; a router works here. 'Switch = L2, router = L3' is the single most useful shortcut on this model."),
            ("Why the model matters", "Troubleshooting runs bottom-up: confirm the link light (L1) before you blame DNS (L7). Security controls map to layers too &mdash; a firewall filtering ports is L4, one inspecting URLs is L7. Naming the layer tells you which tool to reach for."),
            ("Key tools", "<code>ip link</code> (L1/L2) &nbsp;&middot;&nbsp; <code>ip neigh</code> / <code>arp -a</code> (L2 MACs) &nbsp;&middot;&nbsp; <code>ip route</code> (L3) &nbsp;&middot;&nbsp; <code>ss -tuna</code> (L4 ports) &nbsp;&middot;&nbsp; Wireshark expands every layer of a packet in its detail pane"),
        ],
    },
    {
        "id": 46, "title": "46 · The Three-Way Handshake",
        "category": "Transport", "module": "protocols",
        "skill": "Reading the TCP three-way handshake",
        "story": "Before TCP sends a single byte of data it does a handshake. Here are the first "
                 "three packets of a new connection from <code>10.0.0.9</code> to a web server on "
                 "<code>10.0.0.80:443</code>:<br><br>"
                 "<code class='block-code'>No.  Source      Dest        Info\n1    10.0.0.9    10.0.0.80   [SYN]       Seq=0\n2    10.0.0.80   10.0.0.9    [SYN, ACK]  Seq=0 Ack=1\n3    10.0.0.9    10.0.0.80   [ACK]       Seq=1 Ack=1</code><br>"
                 "Name the TCP flag(s) set in each of the three packets, in order.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{p1_p2_p3}</code> &mdash; the flag(s) of packet 1, then 2, "
                 "then 3, lowercase; a packet with two flags is written as one word (an "
                 "<code>ACK</code>+<code>RST</code> packet would be <code>ackrst</code>). Join the three with underscores.",
        "flag": "FLAG{syn_synack_ack}",
        "points": 100,
        "notes": [
            ("SYN, SYN-ACK, ACK", "A TCP connection opens with three packets: the client sends <b>SYN</b> ('let's talk, here's my sequence number'), the server replies <b>SYN-ACK</b> (acknowledges the client and sends its own SYN), and the client sends <b>ACK</b>. Only then does data flow &mdash; the 'three-way handshake'."),
            ("The control flags", "<b>SYN</b> opens, <b>ACK</b> acknowledges received data, <b>FIN</b> politely closes, <b>RST</b> abruptly resets (port closed / refused). A SYN with no matching SYN-ACK means nothing is listening or something dropped it."),
            ("Why it matters for security", "A <b>SYN scan</b> sends SYNs and reads the reply &mdash; SYN-ACK means open, RST means closed &mdash; without finishing the handshake (see <i>Scan Signatures</i>). A flood of half-open SYNs with no final ACK is a <b>SYN flood</b> DoS. The handshake is where a lot of recon and abuse begins."),
            ("Key tools", "Wireshark colourises the handshake; filter <code>tcp.flags.syn==1</code> &nbsp;&middot;&nbsp; <code>tcp.flags.syn==1 &amp;&amp; tcp.flags.ack==1</code> finds SYN-ACKs (open ports) &nbsp;&middot;&nbsp; <code>ss -t state syn-sent</code> shows your own half-open connections"),
        ],
    },
    {
        "id": 47, "title": "47 · Connect or Fire-and-Forget",
        "category": "Transport", "module": "protocols",
        "skill": "Telling TCP, UDP and ICMP apart by behaviour",
        "story": "Three protocols, three jobs. Here's how each behaves:<br><br>"
                 "<code class='block-code'>A  connection-oriented, reliable, ordered; 3-way handshake; uses ports\n   -> the web (HTTP/HTTPS), SSH, server-to-server email\nB  connectionless, no handshake, no delivery guarantee, low overhead; uses ports\n   -> DNS lookups, DHCP, live video/voice (VoIP)\nC  no ports at all; carries control and error/diagnostic messages\n   -> ping and traceroute</code><br>"
                 "And their IP protocol numbers:<br><br>"
                 "<code class='block-code'>IP protocol numbers:   ICMP = 1    TCP = 6    UDP = 17</code><br>"
                 "<b>ping</b> and <b>traceroute</b> open no connection and use no ports &mdash; they ride on "
                 "protocol <b>C</b>. Name that protocol and give its IP protocol number.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{protocol_proto_N}</code> &mdash; the protocol name lowercase, "
                 "then its IP protocol number (e.g. <code>FLAG{tcp_proto_6}</code>).",
        "flag": "FLAG{icmp_proto_1}",
        "points": 100,
        "notes": [
            ("TCP vs UDP", "<b>TCP</b> (proto 6) sets up a connection and guarantees every byte arrives in order &mdash; at the cost of handshakes and retransmits. <b>UDP</b> (proto 17) just fires packets with no setup and no guarantee &mdash; faster and lighter, which is why DNS, DHCP and real-time voice/video use it. 'Reliable but chatty' vs 'fast but lossy'."),
            ("ICMP is neither", "<b>ICMP</b> (proto 1) doesn't carry your data at all &mdash; it carries <i>control</i> messages <i>about</i> the network: echo request/reply (<code>ping</code>), time-exceeded (how <code>traceroute</code> works) and destination-unreachable. It has <b>no port numbers</b>, so you can't 'connect to a port' with ping."),
            ("Why it matters", "Pick the wrong lens and you waste time &mdash; hunting a TCP handshake in UDP traffic, or expecting ports on ICMP. Firewalls often drop ICMP, which is exactly why a host can be up yet not answer ping (see <i>Blocked at the Border</i>). The protocol tells you what evidence even exists."),
            ("Key tools", "Wireshark filters <code>tcp</code>, <code>udp</code>, <code>icmp</code> &nbsp;&middot;&nbsp; <code>ping</code> / <code>traceroute</code> (ICMP) &nbsp;&middot;&nbsp; <code>traceroute -T</code> switches to TCP when ICMP is filtered &nbsp;&middot;&nbsp; <code>/etc/protocols</code> lists the IP protocol numbers"),
        ],
    },
    {
        "id": 48, "title": "48 · The DHCP Lease",
        "category": "Addressing", "module": "protocols",
        "skill": "Reading a DHCP (DORA) lease exchange",
        "story": "A laptop joins the network and gets an address automatically. That's <b>DHCP</b>, a "
                 "four-step exchange nicknamed <b>DORA</b>. Here's the conversation from the DHCP "
                 "server's log:<br><br>"
                 "<code class='block-code'>DHCPDISCOVER from 3c:5a:b4:21:9f:07 via eth0\nDHCPOFFER    on 10.0.0.50 to 3c:5a:b4:21:9f:07\nDHCPREQUEST  for 10.0.0.50 from 3c:5a:b4:21:9f:07\nDHCPACK      on 10.0.0.50 to 3c:5a:b4:21:9f:07  lease-time 86400</code><br>"
                 "The handshake completed. Which IPv4 address did the laptop end up leased?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{leased_a_b_c_d}</code> &mdash; the leased IPv4 address with "
                 "dots written as underscores (e.g. <code>FLAG{leased_192_168_0_5}</code>).",
        "flag": "FLAG{leased_10_0_0_50}",
        "points": 125,
        "notes": [
            ("DORA", "DHCP assigns addresses in four steps: <b>D</b>iscover (client broadcasts 'anyone there?'), <b>O</b>ffer (server proposes an address), <b>R</b>equest (client asks for that specific one), <b>A</b>ck (server confirms and the lease starts). The address isn't really yours until the <b>ACK</b> &mdash; Offer is only a proposal."),
            ("A lease is more than an IP", "DHCP hands out the <b>subnet mask</b>, <b>default gateway</b>, <b>DNS servers</b> and a <b>lease time</b> (here 86400 s = 24 h) as well. A rogue DHCP server can therefore redirect all your traffic by handing out a malicious gateway or DNS &mdash; which is why rogue-DHCP is a real attack."),
            ("Why it matters", "Most 'wrong IP / no IP' problems are DHCP: an exhausted pool, no DHCP server reachable (you fall back to a <code>169.254.x.x</code> APIPA address), or two servers fighting. Reading the DORA exchange shows exactly how far the client got before it failed."),
            ("Key tools", "<code>ip addr</code> to see what you got &nbsp;&middot;&nbsp; <code>sudo dhclient -v eth0</code> to watch DORA live &nbsp;&middot;&nbsp; lease files under <code>/var/lib/dhcp/</code> &nbsp;&middot;&nbsp; Wireshark filter <code>bootp</code> &nbsp;&middot;&nbsp; a <code>169.254.x.x</code> address means DHCP never answered"),
        ],
    },
    {
        "id": 49, "title": "49 · Name the Protocol",
        "category": "Protocols", "module": "protocols",
        "skill": "Identifying an application protocol from its well-known port",
        "story": "A host has four outbound connections open. From the ports alone you can tell what "
                 "each one is:<br><br>"
                 "<code class='block-code'>Proto  Local            Peer                State\ntcp    10.0.0.9:51012   198.51.100.7:21     ESTABLISHED\ntcp    10.0.0.9:51013   198.51.100.7:22     ESTABLISHED\ntcp    10.0.0.9:51014   198.51.100.9:25     ESTABLISHED\ntcp    10.0.0.9:51015   198.51.100.9:443    ESTABLISHED</code><br>"
                 "One of these is this host handing a message off to another mail server &mdash; the "
                 "classic, often-unencrypted <b>server-to-server mail transfer</b> protocol, on its "
                 "well-known port. Name the protocol and its port.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{protocol_on_PORT}</code> &mdash; the protocol name lowercase, "
                 "then its port number (e.g. <code>FLAG{dns_on_53}</code>).",
        "flag": "FLAG{smtp_on_25}",
        "points": 100,
        "notes": [
            ("The core well-known ports", "Memorise the top handful: <b>21</b> FTP, <b>22</b> SSH, <b>23</b> Telnet, <b>25</b> SMTP (mail transfer), <b>53</b> DNS, <b>80</b> HTTP, <b>110</b> POP3, <b>143</b> IMAP, <b>443</b> HTTPS, <b>3389</b> RDP. The port usually names the protocol before you ever see the payload."),
            ("Mail uses several ports", "Server-to-server <b>mail transfer</b> is <b>SMTP on 25</b> &mdash; historically cleartext, which is why it's an interception and exfiltration concern. Clients <i>submit</i> mail on 587 (or 465 with TLS) and <i>read</i> it with IMAP (143/993) or POP3 (110/995). 'Transfer between servers' specifically means 25."),
            ("Cleartext vs encrypted", "FTP (21), Telnet (23), SMTP (25), HTTP (80) and POP3/IMAP (110/143) are cleartext by default &mdash; anything on them can be read off the wire (see <i>Cleartext Credentials</i>). Their encrypted counterparts &mdash; SSH (22), HTTPS (443), SMTPS/IMAPS/POP3S &mdash; are what you want to see in a capture."),
            ("Key tools", "<code>ss -tnp</code> / <code>netstat -tnp</code> for connections &nbsp;&middot;&nbsp; <code>/etc/services</code> maps ports to names &nbsp;&middot;&nbsp; <code>nmap -sV</code> confirms the real service behind a port &nbsp;&middot;&nbsp; Wireshark's <i>Statistics &rarr; Conversations</i> groups traffic by port"),
        ],
    },
    {
        "id": 50, "title": "50 · Static or Learned",
        "category": "Routing", "module": "routing",
        "skill": "Telling static routes from dynamically learned ones",
        "story": "A router's table says not just where traffic goes but <b>how it learned each route</b> "
                 "&mdash; the code letter at the start of the line. Here's <code>show ip route</code>:<br><br>"
                 "<code class='block-code'>Codes: C connected, S static, O OSPF, R RIP\n\nC    10.0.0.0/24   is directly connected, Gig0/0\nO    10.1.0.0/16   [110/20]  via 10.0.0.2, Gig0/0\nS    10.2.0.0/24   [1/0]     via 10.0.0.3\nO    10.3.0.0/16   [110/30]  via 10.0.0.2, Gig0/0\nR    10.4.0.0/16   [120/4]   via 10.0.0.4</code><br>"
                 "One of these routes was typed in by hand (an administrator configured it) rather than "
                 "learned from a routing protocol. Which destination network does that static route reach?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{static_route_to_a_b_c_d}</code> &mdash; the destination network "
                 "address (not the mask) with dots as underscores (e.g. <code>FLAG{static_route_to_172_16_0_0}</code>).",
        "flag": "FLAG{static_route_to_10_2_0_0}",
        "points": 125,
        "notes": [
            ("Static vs dynamic", "A <b>static</b> route (code <code>S</code>) is configured by hand and never changes on its own &mdash; simple and predictable, but someone must update it when the network changes. A <b>dynamic</b> route is learned from a protocol like <b>OSPF</b> (<code>O</code>) or <b>RIP</b> (<code>R</code>), which adapts automatically as links come and go."),
            ("Reading the codes", "The leading letter is how the route was learned: <code>C</code> connected (a directly attached subnet), <code>S</code> static, <code>O</code> OSPF, <code>R</code> RIP, <code>B</code> BGP. The bracket <code>[AD/metric]</code> is the administrative distance and the protocol's metric &mdash; the subject of the next two challenges."),
            ("Why it matters", "Static routes suit small or stub networks and the default route; at scale they become a maintenance trap and a security risk if a stale one points somewhere it shouldn't. Dynamic protocols scale but can be attacked (route injection) if unauthenticated. Knowing which is which tells you where &mdash; and by whom &mdash; a change is made."),
            ("Key tools", "Cisco <code>show ip route</code> &nbsp;&middot;&nbsp; Linux <code>ip route show</code> (routes you added appear as <code>proto static</code>; learned ones as <code>proto zebra/bird</code>) &nbsp;&middot;&nbsp; <code>ip route get &lt;ip&gt;</code> shows which route would actually be used"),
        ],
    },
    {
        "id": 51, "title": "51 · Longest Prefix Wins",
        "category": "Routing", "module": "routing",
        "skill": "Applying longest-prefix-match route selection",
        "story": "When several routes could all deliver a packet, a router uses the <b>most specific</b> one "
                 "&mdash; the longest prefix (biggest mask) that still contains the destination. Not the "
                 "first match, not the default. A packet is headed for <code>10.5.3.9</code>:<br><br>"
                 "<code class='block-code'>Destination    Next hop\n0.0.0.0/0      via 203.0.113.1   (default)\n10.0.0.0/8     via 10.0.0.1\n10.5.0.0/16    via 10.5.0.1\n10.9.0.0/16    via 10.9.0.1</code><br>"
                 "Three of these routes <i>contain</i> <code>10.5.3.9</code>; the router installs the one with "
                 "the longest prefix. Which route wins &mdash; give its network and prefix length?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{via_a_b_c_d_NN}</code> &mdash; the winning route's network with "
                 "dots as underscores, then its prefix length (the default route would be <code>FLAG{via_0_0_0_0_0}</code>).",
        "flag": "FLAG{via_10_5_0_0_16}",
        "points": 150,
        "notes": [
            ("Longest prefix match", "The table is searched for <i>every</i> route that contains the destination, then the one with the <b>longest prefix</b> (most 1-bits in the mask, i.e. most specific) is chosen. <code>/16</code> beats <code>/8</code> beats the <code>/0</code> default &mdash; so a specific route overrides the catch-all without deleting it."),
            ("Is the destination even in the route?", "A destination is 'in' a route if its bits match the network's bits for the length of the prefix. <code>10.5.3.9</code> matches <code>10.5.0.0/16</code> (first 16 bits, <code>10.5</code>, agree) but <i>not</i> <code>10.9.0.0/16</code> (second octet differs). Check membership first, then compare prefix lengths among those that match."),
            ("The default route is just /0", "<code>0.0.0.0/0</code> contains <i>every</i> address at prefix length 0, so it always loses to any more-specific match and only wins when nothing else does &mdash; the 'route of last resort'. Removing it is the 'missing default route' fault from Troubleshooting 101."),
            ("Key tools", "<code>ip route get 10.5.3.9</code> asks the kernel which route it would actually pick &mdash; the fastest way to confirm longest-prefix-match &nbsp;&middot;&nbsp; <code>ip route show</code> / <code>show ip route</code> to read the table &nbsp;&middot;&nbsp; <code>ipcalc</code> to confirm membership"),
        ],
    },
    {
        "id": 52, "title": "52 · Lowest Metric Wins",
        "category": "Routing", "module": "routing",
        "skill": "Breaking a route tie by metric",
        "story": "Longest-prefix-match can tie: two routes to the <b>same</b> network with the <b>same</b> "
                 "prefix, from the same protocol. The router breaks the tie with the <b>metric</b> &mdash; "
                 "the path's cost &mdash; and installs the <b>lowest</b> one. Both of these reach "
                 "<code>10.9.0.0/16</code>, learned by OSPF:<br><br>"
                 "<code class='block-code'>O  10.9.0.0/16  [110/30]  via 192.0.2.1,  Gig0/0\nO  10.9.0.0/16  [110/10]  via 192.0.2.2,  Gig0/1</code><br>"
                 "The bracket is <code>[administrative-distance/metric]</code>. Same network, same prefix, "
                 "same protocol &mdash; so the <b>metric</b> decides. What is the metric of the route the "
                 "router actually installs?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{lowest_metric_NN}</code> &mdash; the winning (lowest) metric "
                 "value (e.g. <code>FLAG{lowest_metric_5}</code>).",
        "flag": "FLAG{lowest_metric_10}",
        "points": 125,
        "notes": [
            ("Metric = cost", "When two routes are otherwise equal the <b>metric</b> decides, and <b>lower is better</b>. It's the protocol's measure of how 'expensive' a path is &mdash; OSPF derives it from link bandwidth, RIP from hop count. The router installs the lowest-metric path and keeps the other in reserve."),
            ("Administrative distance comes first", "The first bracket number is the <b>administrative distance</b> &mdash; how much the router trusts the <i>source</i> of the route (connected 0, static 1, OSPF 110, RIP 120). AD is compared <i>before</i> metric and only matters when routes come from <b>different</b> protocols. Here both are OSPF (AD 110), so AD ties and the metric is the tie-breaker."),
            ("Why it matters", "This is how a network prefers the fast link and fails over to the slow one: give the backup a higher metric and it only carries traffic when the primary drops. Mis-set a metric and traffic takes the scenic route &mdash; the classic 'it works but it's slow' fault."),
            ("Key tools", "<code>show ip route</code> shows the installed route; <code>show ip ospf</code> / <code>show ip protocols</code> the metrics &nbsp;&middot;&nbsp; on Linux <code>ip route</code> shows a <code>metric</code> value and <code>ip route get</code> the chosen path &nbsp;&middot;&nbsp; lower metric = preferred"),
        ],
    },
    {
        "id": 53, "title": "53 · Counting the Hops",
        "category": "Delivery", "module": "routing",
        "skill": "Computing hop count from TTL decrement",
        "story": "Every IP packet carries a <b>TTL</b> (time to live) that each router <b>decrements by one</b> "
                 "as it forwards the packet. It stops packets looping forever, and it's exactly how "
                 "<code>traceroute</code> maps a path. A packet arrives at your host and you inspect it:<br><br>"
                 "<code class='block-code'>$ tshark -r capture.pcap -Y 'ip.src==198.51.100.20' -T fields -e ip.ttl\n57</code><br>"
                 "The sender is a Linux host, which starts TTL at the common default of <b>64</b>. The packet "
                 "arrived with TTL <b>57</b>, so each router in between subtracted one. How many hops away "
                 "is the sender?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{NN_hops}</code> &mdash; the number of hops (e.g. <code>FLAG{3_hops}</code>).",
        "flag": "FLAG{7_hops}",
        "points": 150,
        "notes": [
            ("TTL counts down", "The IPv4 <b>TTL</b> field (IPv6 calls it <i>hop limit</i>) starts at a sender default and each router subtracts one. At 0 the packet is dropped and an ICMP <i>time-exceeded</i> is returned &mdash; and that drop-and-report is exactly what <code>traceroute</code> exploits by sending packets with TTL 1, 2, 3&hellip; to reveal each hop in turn."),
            ("Common starting values", "Defaults differ by OS: <b>Linux/macOS start at 64</b>, <b>Windows at 128</b>, many routers at 255. A received TTL near 60 came from a *nix host a few hops away; one near 120 from Windows. Starting default &minus; received TTL = hops traversed &mdash; also a crude OS fingerprint."),
            ("Why it matters", "A sudden change in a host's observed TTL can mean the path changed or that something is relaying/spoofing it. Low TTLs that never finish a traceroute point to a routing loop. And a mis-set low TTL can make a distant service simply unreachable."),
            ("Key tools", "<code>ping</code> prints the reply TTL &nbsp;&middot;&nbsp; <code>traceroute</code> / <code>tracepath</code> / <code>mtr</code> walk the hops &nbsp;&middot;&nbsp; Wireshark field <code>ip.ttl</code> &nbsp;&middot;&nbsp; <code>tshark -T fields -e ip.ttl</code> as shown"),
        ],
    },
]


# ── Linux Essentials + Windows & AD + Security Fundamentals (inline-data tracks) ──
CHALLENGES += [
    {
        "id": 54, "title": "54 · Reading Permissions",
        "category": "Permissions", "module": "linux",
        "skill": "Converting rwx permission bits to an octal mode",
        "story": "Linux permissions are three groups of <code>rwx</code> &mdash; owner, group, other "
                 "&mdash; and each group is a single octal digit (<b>r=4, w=2, x=1</b>, added up). "
                 "Here's a file:<br><br>"
                 "<code class='block-code'>$ ls -l deploy.sh\n-rwxr-x---  1 deploy ops  482 Dec  3 09:14 deploy.sh</code><br>"
                 "Ignore the leading <code>-</code> (that's the file type). Convert the nine permission "
                 "bits to their three-digit octal mode &mdash; the number you'd pass to <code>chmod</code>.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{mode_NNN}</code> &mdash; the three octal digits (e.g. a "
                 "world-readable script <code>-rwxr-xr-x</code> would be <code>FLAG{mode_755}</code>).",
        "flag": "FLAG{mode_750}",
        "points": 100,
        "notes": [
            ("r=4, w=2, x=1", "Each permission group is the sum of its bits: read 4, write 2, execute 1. So <code>rwx</code> = 7, <code>rw-</code> = 6, <code>r-x</code> = 5, <code>r--</code> = 4, <code>---</code> = 0. Three groups give three digits: owner, then group, then other."),
            ("Reading ls -l", "The first character is the type (<code>-</code> file, <code>d</code> directory, <code>l</code> symlink). The next nine are the permissions in three triples. <code>-rwxr-x---</code> is owner <code>rwx</code>=7, group <code>r-x</code>=5, other <code>---</code>=0 &rarr; mode 750. The names after are owner and group (<code>deploy</code> / <code>ops</code>)."),
            ("Why it matters", "Over-permissive files are a classic finding: a <code>777</code> script anyone can rewrite, a world-readable private key (<code>644</code> on an <code>id_rsa</code> is an instant fail), a config exposing secrets. 'Least privilege' on the filesystem is just the smallest mode that still works."),
            ("Key tools", "<code>ls -l</code> / <code>stat -c '%a %n'</code> prints the octal mode directly &nbsp;&middot;&nbsp; <code>chmod 750 file</code> sets it &nbsp;&middot;&nbsp; <code>find / -perm -4000</code> hunts risky bits &nbsp;&middot;&nbsp; <code>umask</code> sets the default for new files"),
        ],
    },
    {
        "id": 55, "title": "55 · The Set-User-ID Bit",
        "category": "Permissions", "module": "linux",
        "skill": "Spotting a SUID binary in a permission listing",
        "story": "Most of the time execute shows as <code>x</code>. But when a binary has the "
                 "<b>set-user-ID (SUID)</b> bit, the owner's execute slot shows an <code>s</code> instead "
                 "&mdash; and the program runs with its <i>owner's</i> privileges, not yours. On a root-owned "
                 "file that means it runs as root. Here's <code>/usr/bin</code>:<br><br>"
                 "<code class='block-code'>$ ls -l /usr/bin\n-rwxr-xr-x 1 root root   35k Jan 10  2024 wget\n-rwsr-xr-x 1 root root   59k Jan 10  2024 passwd\n-rwxr-xr-x 1 root root   44k Jan 10  2024 curl\n-rwxr-xr-x 1 root root  120k Jan 10  2024 vim</code><br>"
                 "One of these runs as its owner, not as the caller. Name the binary that has the SUID bit set.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{suid_on_NAME}</code> &mdash; the binary's name (e.g. "
                 "<code>FLAG{suid_on_sudo}</code>).",
        "flag": "FLAG{suid_on_passwd}",
        "points": 125,
        "notes": [
            ("The s bit", "SUID replaces the owner's <code>x</code> with <code>s</code> (octal 4000, e.g. <code>chmod 4755</code>). The program then runs with the file owner's user-ID. <code>passwd</code> legitimately needs it so an ordinary user can update the root-owned shadow file. A capital <code>S</code> means the bit is set but execute isn't &mdash; usually a mistake."),
            ("SUID vs SGID vs sticky", "SUID (4000) runs as the file's owner; SGID (2000, shows <code>s</code> in the group slot) runs as the group or, on a directory, makes new files inherit the group; the sticky bit (1000, <code>t</code> on <code>/tmp</code>) stops users deleting each other's files. All three sit just left of the normal nine bits."),
            ("Why it matters", "A SUID-root binary is a privilege-escalation magnet: if it can be made to run a shell, read a file or write where it shouldn't, a normal user becomes root. Enumerating SUID binaries is step one of Linux privesc &mdash; GTFOBins catalogues the exploitable ones. An unexpected SUID file is a red flag."),
            ("Key tools", "<code>find / -perm -4000 -type f 2&gt;/dev/null</code> lists every SUID binary &nbsp;&middot;&nbsp; <code>ls -l</code> shows the <code>s</code> &nbsp;&middot;&nbsp; <code>chmod u+s</code> / <code>u-s</code> sets/clears it &nbsp;&middot;&nbsp; cross-check names against GTFOBins"),
        ],
    },
    {
        "id": 56, "title": "56 · The Runaway Process",
        "category": "Processes", "module": "linux",
        "skill": "Finding the top-CPU process in ps output",
        "story": "A server's load is through the roof. You grab a process snapshot:<br><br>"
                 "<code class='block-code'>$ ps aux --sort=-%cpu | head\nUSER   PID   %CPU %MEM  COMMAND\nwww     991   3.2  1.1  nginx: worker\nmysql  1180   7.5  8.4  mysqld\ndeploy 2291  98.7  2.0  /usr/bin/python3 /opt/import/backfill.py\nroot    412   0.4  0.3  systemd-journald\nredis  1507   1.9  2.2  redis-server</code><br>"
                 "One process is pegging a whole CPU core. Give the PID of the runaway process.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{pid_NNNN}</code> &mdash; the process ID (e.g. <code>FLAG{pid_412}</code>).",
        "flag": "FLAG{pid_2291}",
        "points": 100,
        "notes": [
            ("Reading ps aux", "<code>ps aux</code> columns: USER, PID, %CPU, %MEM, then the COMMAND. <code>--sort=-%cpu</code> puts the heaviest first. A single-threaded process can show up to 100% (one full core); on multi-core boxes totals can exceed 100%. Here 98.7% is one core maxed out."),
            ("ps vs top", "<code>ps</code> is a one-shot snapshot; <code>top</code> / <code>htop</code> refresh live so you can watch a spike build. In <code>top</code>, press <kbd>P</kbd> to sort by CPU, <kbd>M</kbd> by memory. For a hung process you usually want the PID to inspect or kill it."),
            ("Why it matters", "Runaway CPU is either a bug, a stuck loop, or something malicious (a crypto-miner is the classic). The PID is your handle: <code>ls -l /proc/&lt;pid&gt;/exe</code> shows the real binary, <code>/proc/&lt;pid&gt;/cmdline</code> the full command, and <code>kill</code> stops it. Confirm what it is before you kill it."),
            ("Key tools", "<code>ps aux --sort=-%cpu</code> &nbsp;&middot;&nbsp; <code>top</code> / <code>htop</code> &nbsp;&middot;&nbsp; <code>pidstat 1</code> for per-process CPU over time &nbsp;&middot;&nbsp; <code>ls -l /proc/&lt;pid&gt;/exe</code> and <code>cat /proc/&lt;pid&gt;/cmdline</code> to identify it &nbsp;&middot;&nbsp; <code>kill</code> / <code>kill -9</code>"),
        ],
    },
    {
        "id": 57, "title": "57 · Count the Matches",
        "category": "Text Tools", "module": "linux",
        "skill": "Counting matching lines with grep -c",
        "story": "You're asked how many users on a host have an interactive bash shell. The relevant "
                 "lines of <code>/etc/passwd</code>:<br><br>"
                 "<code class='block-code'>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nsvc-web:x:1001:1001::/srv/web:/usr/sbin/nologin\nj.okafor:x:1002:1002::/home/j.okafor:/bin/bash\nm.reyes:x:1003:1003::/home/m.reyes:/bin/bash\nbackup:x:1004:1004::/var/backups:/bin/bash\nsvc-sql:x:1005:1005::/srv/sql:/usr/sbin/nologin\nl.novak:x:1006:1006::/home/l.novak:/bin/bash</code><br>"
                 "Count the accounts whose login shell is <code>/bin/bash</code> (the last field). "
                 "Don't miscount &mdash; <code>nologin</code> accounts can't log in interactively.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{count_N}</code> &mdash; the number of matching accounts "
                 "(e.g. <code>FLAG{count_9}</code>).",
        "flag": "FLAG{count_5}",
        "points": 100,
        "notes": [
            ("grep -c counts lines", "<code>grep -c PATTERN file</code> prints how many <i>lines</i> match, not how many files. Anchor the pattern so you match the shell field and nothing else: <code>grep -c '/bin/bash$'</code> ties it to the end of the line, so a home dir that merely contains the text won't false-match."),
            ("Match the right thing", "Loose patterns over-count. <code>bash</code> alone would also hit <code>/bin/bash-static</code> or a comment; <code>:/bin/bash$</code> or <code>/bin/bash$</code> pins it to the final field. When a count matters, make the pattern specific and eyeball a few lines with <code>grep -n</code> to be sure."),
            ("Why it matters", "'How many accounts can actually log in?' is a real audit question &mdash; service accounts should be <code>nologin</code>, and a service account with a real shell is a finding. Counting cleanly with <code>grep -c</code> (then listing with plain <code>grep</code>) is the daily bread of log and config review."),
            ("Key tools", "<code>grep -c '/bin/bash$' /etc/passwd</code> &nbsp;&middot;&nbsp; <code>grep -n</code> to see which lines &nbsp;&middot;&nbsp; <code>awk -F: '$7==\"/bin/bash\"' /etc/passwd | wc -l</code> as a cross-check &nbsp;&middot;&nbsp; <code>getent passwd</code> for all sources, not just the file"),
        ],
    },
    {
        "id": 58, "title": "58 · The Right Column",
        "category": "Text Tools", "module": "linux",
        "skill": "Extracting a field with awk",
        "story": "<code>/etc/passwd</code> is colon-separated: <code>name:x:UID:GID:comment:home:shell</code>. "
                 "You need the <b>UID</b> (the third field) of the account <code>m.reyes</code>:<br><br>"
                 "<code class='block-code'>svc-web:x:1001:1001::/srv/web:/usr/sbin/nologin\nj.okafor:x:1002:1002::/home/j.okafor:/bin/bash\nm.reyes:x:1012:1003::/home/m.reyes:/bin/bash\nbackup:x:1004:1004::/var/backups:/bin/bash</code><br>"
                 "Read the UID &mdash; the third colon-separated field &mdash; from the <code>m.reyes</code> line. "
                 "(Mind the gap: the UID and GID differ on that row.)<br><br>"
                 "<b>Flag format:</b> <code>FLAG{uid_NNNN}</code> &mdash; the numeric UID (e.g. <code>FLAG{uid_1000}</code>).",
        "flag": "FLAG{uid_1012}",
        "points": 125,
        "notes": [
            ("awk splits on a delimiter", "<code>awk -F: '{print $3}'</code> sets the field separator to <code>:</code> and prints the third field. Add a condition to pick the row: <code>awk -F: '$1==\"m.reyes\"{print $3}'</code> prints only that user's UID. Fields are 1-indexed; <code>$0</code> is the whole line."),
            ("Why fields beat eyeballing", "Counting colons by hand goes wrong fast, especially when a field is empty (note the <code>::</code> &mdash; an empty comment field). Letting <code>awk</code> or <code>cut -d: -f3</code> split on the delimiter removes the guesswork, and it scales to thousands of rows."),
            ("Why it matters", "UID <b>0</b> is root &mdash; any account with UID 0 is root, whatever it's called, which is a backdoor technique worth catching. Low UIDs are system accounts; human users usually start at 1000. Pulling a specific field out of a structured file is the core skill behind every log and CSV triage."),
            ("Key tools", "<code>awk -F: '$1==\"m.reyes\"{print $3}' /etc/passwd</code> &nbsp;&middot;&nbsp; <code>cut -d: -f3</code> &nbsp;&middot;&nbsp; <code>getent passwd m.reyes</code> &nbsp;&middot;&nbsp; <code>id m.reyes</code> to resolve it directly &nbsp;&middot;&nbsp; <code>awk -F: '$3==0' /etc/passwd</code> finds every UID-0 account"),
        ],
    },
    {
        "id": 59, "title": "59 · Who's Listening",
        "category": "Networking CLI", "module": "linux",
        "skill": "Mapping a listening socket to its owning PID with ss",
        "story": "A security scan flagged something listening on <code>0.0.0.0:8080</code> &mdash; reachable "
                 "from anywhere. You need to know which process to go ask about. Run <code>ss</code>:<br><br>"
                 "<code class='block-code'>$ ss -tlnp\nState   Local Address:Port   Process\nLISTEN  127.0.0.1:5432       users:((\"postgres\",pid=1507,fd=5))\nLISTEN  0.0.0.0:22           users:((\"sshd\",pid=712,fd=3))\nLISTEN  0.0.0.0:8080         users:((\"python3\",pid=1180,fd=3))\nLISTEN  127.0.0.1:6379       users:((\"redis-server\",pid=990,fd=6))</code><br>"
                 "Find the socket bound to <code>0.0.0.0:8080</code> and read the PID of the process that owns it.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{pid_NNNN}</code> &mdash; the owning process ID (e.g. <code>FLAG{pid_990}</code>).",
        "flag": "FLAG{pid_1180}",
        "points": 100,
        "notes": [
            ("ss -tlnp decoded", "<code>t</code> TCP, <code>l</code> listening, <code>n</code> numeric (don't resolve names/ports), <code>p</code> show the process. The <code>users:((...pid=N...))</code> field names the program and its PID. <code>ss</code> is the modern replacement for <code>netstat -tlnp</code>."),
            ("Bind address matters", "<code>127.0.0.1:8080</code> only accepts local connections; <code>0.0.0.0:8080</code> accepts them on <i>every</i> interface, including any public one. Same port, very different exposure &mdash; the bind address is half the risk (the other half is the port, see Networking 101 #36)."),
            ("Why it matters", "'What is listening, and who owns it?' is the first question in both hardening and incident response. The PID is the thread you pull: <code>ls -l /proc/&lt;pid&gt;/exe</code> for the binary, <code>/proc/&lt;pid&gt;/cmdline</code> for how it started. An unexpected public listener owned by an odd process is how you catch a backdoor or a shell."),
            ("Key tools", "<code>ss -tlnp</code> / <code>ss -tulnp</code> (add UDP) &nbsp;&middot;&nbsp; <code>netstat -tlnp</code> &nbsp;&middot;&nbsp; <code>lsof -i :8080</code> &nbsp;&middot;&nbsp; <code>fuser 8080/tcp</code> &nbsp;&middot;&nbsp; then <code>ps -p &lt;pid&gt; -o pid,user,cmd</code> to identify it"),
        ],
    },
    {
        "id": 60, "title": "60 · Read the Event",
        "category": "Event Viewer", "module": "windows",
        "skill": "Recognising the Windows failed-logon event ID",
        "story": "Windows writes every security-relevant action to the <b>Security</b> event log, each with "
                 "an <b>Event ID</b>. Here's one entry from a domain controller:<br><br>"
                 "<code class='block-code'>Log Name:      Security\nSource:        Microsoft-Windows-Security-Auditing\nEvent ID:      4625\nTask Category: Logon\nKeywords:      Audit Failure\nAccount Name:  j.okafor\nFailure Reason: Unknown user name or bad password\nStatus:        0xC000006D</code><br>"
                 "This entry records a <b>failed</b> logon attempt. Give the Event ID that identifies a "
                 "failed logon.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{event_NNNN}</code> &mdash; the numeric Event ID (e.g. a "
                 "successful logon is <code>FLAG{event_4624}</code>).",
        "flag": "FLAG{event_4625}",
        "points": 100,
        "notes": [
            ("The logon event IDs", "<b>4624</b> = successful logon, <b>4625</b> = failed logon, <b>4634</b>/<b>4647</b> = logoff, <b>4648</b> = logon with explicit credentials. 'Audit Failure' in Keywords plus 4625 is the signature of a bad password attempt &mdash; and a burst of them is a brute force."),
            ("Reading an event", "The key fields are Event ID (what happened), Account Name (to whom), Keywords (Audit Success/Failure), and the status code. <code>0xC000006D</code> is 'bad username or password'; <code>0xC0000234</code> is 'account locked out'. The sub-status often says precisely why."),
            ("Why it matters", "4625 is the single most useful Windows detection: many 4625s then one 4624 for the same account is a successful brute force (the Windows twin of the auth-log challenge in the Logs track). SIEMs alert on 4625 rate and on 4625 followed by 4624. Knowing the IDs lets you write the rule."),
            ("Key tools", "Event Viewer &rarr; Windows Logs &rarr; Security &nbsp;&middot;&nbsp; <code>wevtutil qe Security /q:\"*[System[(EventID=4625)]]\"</code> &nbsp;&middot;&nbsp; PowerShell <code>Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625}</code> &nbsp;&middot;&nbsp; forward to a SIEM via WEF/Sysmon"),
        ],
    },
    {
        "id": 61, "title": "61 · The Logon Type",
        "category": "Event Viewer", "module": "windows",
        "skill": "Reading the Logon Type on a Windows logon event",
        "story": "A successful logon (4624) carries a <b>Logon Type</b> that says <i>how</i> the user "
                 "authenticated. During an investigation you find this:<br><br>"
                 "<code class='block-code'>Event ID:      4624\nTask Category: Logon\nAccount Name:  svc-backup\nLogon Type:    10\nSource Network Address: 203.0.113.44\nAuth Package:  Negotiate</code><br>"
                 "Logon Type tells you the method. This one is a remote interactive (Remote Desktop) logon "
                 "&mdash; a service account logging in over RDP from an external address, which is worth a "
                 "second look. Give the Logon Type number shown.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{logon_type_NN}</code> &mdash; the number (e.g. an interactive "
                 "console logon is <code>FLAG{logon_type_2}</code>).",
        "flag": "FLAG{logon_type_10}",
        "points": 125,
        "notes": [
            ("The common logon types", "<b>2</b> interactive (at the console), <b>3</b> network (file share, most common), <b>4</b> batch, <b>5</b> service, <b>7</b> unlock, <b>8</b> network cleartext, <b>9</b> new-credentials (runas), <b>10</b> remote interactive (RDP/Terminal Services), <b>11</b> cached. Type 10 = someone is on the box via Remote Desktop."),
            ("Why the type matters", "The same 4624 means very different things by type. Type 10 (RDP) on a server, especially by a service account or from an external IP, is a lateral-movement and hands-on-keyboard indicator. Type 3 is routine. The Source Network Address tells you from where."),
            ("Service accounts shouldn't RDP", "A <code>svc-*</code> account exists to run a service (logon type 5), not to log in interactively. An RDP (type 10) logon by a service account is a strong sign the credential has been stolen and is being used by a person. Pair it with the source IP and the time."),
            ("Key tools", "<code>Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624}</code> then inspect <code>LogonType</code> &nbsp;&middot;&nbsp; filter RDP with Microsoft-Windows-TerminalServices logs &nbsp;&middot;&nbsp; correlate Source Network Address against known admin jump hosts"),
        ],
    },
    {
        "id": 62, "title": "62 · Autorun in the Registry",
        "category": "Registry", "module": "windows",
        "skill": "Finding a Run-key persistence entry in the registry",
        "story": "Malware loves to survive a reboot. The classic trick is an autostart entry under a "
                 "<b>Run</b> key &mdash; every value there launches at logon. You dump the user's Run key:<br><br>"
                 "<code class='block-code'>HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\n    OneDrive      REG_SZ   \"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe\" /background\n    Teams         REG_SZ   \"C:\\Users\\m.reyes\\AppData\\Local\\Microsoft\\Teams\\Update.exe\"\n    SysUpdate     REG_SZ   \"C:\\Users\\m.reyes\\AppData\\Roaming\\svch0st.exe\"\n    Steam         REG_SZ   \"C:\\Program Files (x86)\\Steam\\steam.exe\" -silent</code><br>"
                 "Three of these are normal apps. One launches a suspicious binary from a user-writable "
                 "<code>AppData</code> path with a lookalike name. Give the <b>value name</b> of the "
                 "persistence entry.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{autorun_NAME}</code> &mdash; the registry value's name (e.g. "
                 "<code>FLAG{autorun_Steam}</code>).",
        "flag": "FLAG{autorun_SysUpdate}",
        "points": 125,
        "notes": [
            ("Run keys", "<code>...\\CurrentVersion\\Run</code> under both <b>HKCU</b> (this user) and <b>HKLM</b> (all users) launches every listed value at logon. <code>RunOnce</code> does it once then deletes the entry. These are the most-used persistence locations on Windows and the first place to look after a compromise."),
            ("What looks wrong here", "Legit apps run from <code>Program Files</code> with a sensible name. <code>svch0st.exe</code> is a typosquat of the real <code>svchost.exe</code>, and it lives in <code>AppData\\Roaming</code> &mdash; a user-writable folder no genuine installer targets for a system-sounding tool. Name + path together give it away."),
            ("Why it matters", "Autorun persistence is how a foothold survives reboots and logoffs. Autoruns (Sysinternals) and EDR enumerate every autostart extensibility point (ASEP) &mdash; Run keys, services, scheduled tasks, startup folder. Reading a Run key by eye and spotting the odd one out is the entry-level version of that."),
            ("Key tools", "<code>reg query HKCU\\...\\Run</code> and the HKLM equivalent &nbsp;&middot;&nbsp; Sysinternals <b>Autoruns</b> &nbsp;&middot;&nbsp; PowerShell <code>Get-ItemProperty HKCU:\\...\\Run</code> &nbsp;&middot;&nbsp; check the startup folder and <code>schtasks</code> too"),
        ],
    },
    {
        "id": 63, "title": "63 · Password Policy",
        "category": "Group Policy", "module": "windows",
        "skill": "Reading an enforced setting from a Group Policy dump",
        "story": "<b>Group Policy</b> pushes settings to every machine in a domain. Here's the password "
                 "policy section of a <code>gpresult</code> report for the default domain policy:<br><br>"
                 "<code class='block-code'>Account Policies / Password Policy\n    Enforce password history           24 passwords\n    Maximum password age                90 days\n    Minimum password age                 1 day\n    Minimum password length             14 characters\n    Password must meet complexity        Enabled\n    Store passwords reversible encrypt   Disabled</code><br>"
                 "What minimum password length does this policy enforce? Read the value, in characters.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{min_length_NN}</code> &mdash; the number of characters (e.g. "
                 "<code>FLAG{min_length_8}</code>).",
        "flag": "FLAG{min_length_14}",
        "points": 100,
        "notes": [
            ("What a password policy sets", "The core knobs: minimum length, complexity, maximum age (forced rotation), minimum age (stops instant re-use cycling), and history (how many old passwords are remembered). 14 + complexity is a common baseline; modern guidance (NIST) leans toward longer length and <i>fewer</i> forced rotations."),
            ("Group Policy basics", "A GPO is a set of settings linked to a site, domain or OU; machines apply them at boot and on refresh. <code>gpresult</code> shows the <i>resulting</i> policy after all GPOs merge (the 'Resultant Set of Policy'). 'Store passwords using reversible encryption' should always be Disabled &mdash; Enabled means cleartext-equivalent storage."),
            ("Why it matters", "Password policy is a top audit item and an attacker's recon target: a low minimum length or no lockout makes brute force and password-spray viable. Reading a GPO dump to confirm what's actually enforced (not just what someone thinks is set) is routine blue-team and compliance work."),
            ("Key tools", "<code>gpresult /r</code> / <code>/h report.html</code> &nbsp;&middot;&nbsp; <code>secpol.msc</code> (local) &nbsp;&middot;&nbsp; <code>net accounts</code> shows the effective policy &nbsp;&middot;&nbsp; PowerShell <code>Get-ADDefaultDomainPasswordPolicy</code> &nbsp;&middot;&nbsp; <code>rsop.msc</code> for the resultant set"),
        ],
    },
    {
        "id": 64, "title": "64 · Who's in Domain Admins",
        "category": "Active Directory", "module": "windows",
        "skill": "Reading privileged group membership in Active Directory",
        "story": "<b>Domain Admins</b> is the most powerful group in an Active Directory domain &mdash; "
                 "effectively full control of every machine. It should contain only a tiny, known set of "
                 "accounts. You list it:<br><br>"
                 "<code class='block-code'>C:\\> net group \"Domain Admins\" /domain\nGroup name     Domain Admins\nComment        Designated administrators of the domain\n\nMembers\n-------------------------------------------------------------\nAdministrator            a.singh-adm            svc-backup\nThe command completed successfully.</code><br>"
                 "Two of these are expected: the built-in <code>Administrator</code> and a named admin "
                 "account (<code>-adm</code>). The third is a <b>service account</b> that has no business "
                 "being a domain admin. Name the account that shouldn't be there.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{da_member_NAME}</code> &mdash; the account name, with any "
                 "hyphen written as an underscore (e.g. <code>FLAG{da_member_j_doe}</code>).",
        "flag": "FLAG{da_member_svc_backup}",
        "points": 125,
        "notes": [
            ("Privileged groups", "<b>Domain Admins</b>, <b>Enterprise Admins</b> and <b>Schema Admins</b> are the AD crown jewels; local <b>Administrators</b> and <b>Backup Operators</b> matter per-host. Membership should be minimal, named, and reviewed. A dedicated admin account (<code>-adm</code>) separate from a daily-driver login is good practice."),
            ("Why a service account here is wrong", "Service accounts run unattended with passwords that rarely change and are often readable by apps &mdash; a terrible thing to grant domain-wide admin. Attackers add their foothold account to Domain Admins for persistence, and 'service account in DA' is a top finding in every AD review (and what tools like BloodHound surface)."),
            ("Why it matters", "One extra member of Domain Admins can mean total domain compromise. Enumerating privileged-group membership is step one of both hardening and incident response; an unexpected or stale member is the lead you chase. Tiered admin models exist precisely to keep this list short."),
            ("Key tools", "<code>net group \"Domain Admins\" /domain</code> &nbsp;&middot;&nbsp; PowerShell <code>Get-ADGroupMember \"Domain Admins\"</code> &nbsp;&middot;&nbsp; <code>Get-ADGroupMember -Recursive</code> catches nested groups &nbsp;&middot;&nbsp; BloodHound maps who can reach DA indirectly"),
        ],
    },
    {
        "id": 65, "title": "65 · The CIA Triad",
        "category": "Concepts", "module": "security",
        "skill": "Classifying an incident against the CIA triad",
        "story": "Security goals come down to three properties &mdash; the <b>CIA triad</b>:<br><br>"
                 "<code class='block-code'>Confidentiality  keeping data secret from those not allowed to see it\nIntegrity        keeping data accurate and unaltered; detecting tampering\nAvailability     keeping systems and data reachable when needed</code><br>"
                 "Now an incident:<br><br>"
                 "<code class='block-code'>An attacker with write access to the billing database quietly\nchanged customer account balances. Nothing was taken offline and\nno records were copied out — the numbers were simply altered.</code><br>"
                 "Which property of the triad does this incident attack most directly? Nothing was stolen "
                 "(not confidentiality) and nothing went down (not availability) &mdash; the data was "
                 "<i>altered</i>.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{cia_WORD}</code> &mdash; the single triad property, lowercase "
                 "(e.g. <code>FLAG{cia_availability}</code>).",
        "flag": "FLAG{cia_integrity}",
        "points": 100,
        "notes": [
            ("The three properties", "<b>Confidentiality</b> = only authorised people can read it (broken by a data leak). <b>Integrity</b> = data is accurate and any change is authorised and detectable (broken by tampering). <b>Availability</b> = it's there when you need it (broken by an outage or ransomware). Every control serves one or more of these."),
            ("Mapping attacks to the triad", "Data theft / eavesdropping &rarr; confidentiality. Tampering, fraud, unauthorised changes &rarr; integrity. DoS, ransomware, deletion &rarr; availability. Some incidents hit more than one (ransomware harms availability and, if it also exfiltrates, confidentiality). Here the balances were changed, not read or deleted &mdash; integrity."),
            ("Why it matters", "The triad is the vocabulary of risk. Naming which property an incident or a control touches keeps conversations precise: a backup protects availability and integrity, encryption protects confidentiality, a hash or signature protects integrity. It's the first model every framework builds on."),
            ("Key tools", "Not a tool challenge &mdash; it's a lens. Integrity controls in practice: hashes and checksums, digital signatures, database constraints and audit logs, file-integrity monitoring (AIDE, Tripwire), and access control that limits who can write."),
        ],
    },
    {
        "id": 66, "title": "66 · Who Are You vs What You Can Do",
        "category": "Concepts", "module": "security",
        "skill": "Distinguishing authentication from authorization",
        "story": "Two words that sound alike and mean different things:<br><br>"
                 "<code class='block-code'>Authentication  proving WHO you are      (password, MFA, key, badge)\nAuthorization   what you are ALLOWED to do (permissions, roles, ACLs)</code><br>"
                 "A web app logs this sequence for one user:<br><br>"
                 "<code class='block-code'>10:02  login: user j.okafor — password accepted, MFA passed   200 OK\n10:03  GET /dashboard                                         200 OK\n10:04  GET /admin/users  — valid session, role=viewer         403 Forbidden</code><br>"
                 "The user proved who they are (login succeeded) but was refused at <code>/admin/users</code>. "
                 "Which of the two checks <b>failed</b> at 10:04?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{failed_WORD}</code> &mdash; the one that failed, lowercase "
                 "(e.g. <code>FLAG{failed_authentication}</code>).",
        "flag": "FLAG{failed_authorization}",
        "points": 100,
        "notes": [
            ("AuthN vs AuthZ", "<b>Authentication (AuthN)</b> answers 'who are you?' and happens first &mdash; password, MFA, certificate, passkey. <b>Authorization (AuthZ)</b> answers 'are you allowed to do this?' and happens after, on every request &mdash; roles, permissions, ACLs. You can be authenticated and still not authorized."),
            ("Reading the clues", "HTTP makes the split visible: <b>401 Unauthorized</b> actually means 'not authenticated' (log in), while <b>403 Forbidden</b> means 'authenticated but not authorized' (you're known, but not allowed). Here the login succeeded and the 403 is an authorization failure &mdash; the role <code>viewer</code> can't reach an admin page."),
            ("Why it matters", "Most access-control bugs are <i>authorization</i> bugs: the user is logged in but the app forgets to check whether they're allowed, so changing an ID in the URL reveals someone else's data (IDOR / broken access control &mdash; #1 in the OWASP Top 10). AuthN gets the headlines; AuthZ is where the breaches hide."),
            ("Key tools", "Not a tool challenge. In practice: enforce AuthZ server-side on every request, not in the UI; use role/attribute-based checks; test by changing IDs and roles; 401 vs 403 in logs is your quick tell for which layer failed."),
        ],
    },
    {
        "id": 67, "title": "67 · One Key or Two",
        "category": "Crypto", "module": "security",
        "skill": "Telling symmetric from asymmetric cryptography",
        "story": "Two families of encryption, split by how many keys:<br><br>"
                 "<code class='block-code'>Family A — ONE shared secret key encrypts and decrypts.\n           Fast; good for bulk data. Both sides must already share the key.\n           Examples: AES, ChaCha20, 3DES\nFamily B — a KEY PAIR: a public key anyone can have, and a private\n           key kept secret. Encrypt with one, decrypt with the other.\n           Solves key exchange and enables signatures. Slower.\n           Examples: RSA, ECC, Diffie-Hellman</code><br>"
                 "You send a file to someone by encrypting it with <b>their public key</b>, so only their "
                 "private key can open it. Which family does <b>RSA</b> belong to &mdash; the one-key family "
                 "or the key-pair family?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{rsa_is_WORD}</code> &mdash; <code>symmetric</code> or "
                 "<code>asymmetric</code> (e.g. <code>FLAG{rsa_is_symmetric}</code> if you think it's the "
                 "one-key family).",
        "flag": "FLAG{rsa_is_asymmetric}",
        "points": 100,
        "notes": [
            ("Symmetric = one key", "Symmetric ciphers (AES, ChaCha20) use a single shared secret for both encrypt and decrypt. They're fast and do the heavy lifting on bulk data &mdash; but both parties must somehow already share the key, which is the hard part."),
            ("Asymmetric = a key pair", "Public-key crypto (RSA, ECC, Diffie-Hellman) uses a mathematically linked pair: a public key you hand out and a private key you guard. Encrypt to someone with their public key (only their private key opens it); sign with your private key (anyone verifies with your public key). Slower, so it's used to exchange a symmetric key, not to bulk-encrypt."),
            ("They work together", "Real systems are hybrid: asymmetric crypto to authenticate and agree on a session key, then fast symmetric crypto for the actual data. TLS does exactly this (next challenge). PKI &mdash; certificates and CAs &mdash; is the trust layer that tells you whose public key you really have."),
            ("Why it matters", "Mixing them up leads to real mistakes: trying to bulk-encrypt with RSA, or assuming a shared password gives you signatures. Knowing which family a tool is tells you what it can and can't do &mdash; secrecy, key exchange, or proof of origin."),
        ],
    },
    {
        "id": 68, "title": "68 · The TLS Handshake",
        "category": "Crypto", "module": "security",
        "skill": "Identifying which TLS step proves the server's identity",
        "story": "When your browser opens an <code>https://</code> site, TLS runs a short handshake before any "
                 "page data flows:<br><br>"
                 "<code class='block-code'>1  Client -> Server   ClientHello     (TLS versions, cipher list, random)\n2  Server -> Client   ServerHello     (chosen cipher, random)\n3  Server -> Client   Certificate     (server's cert, signed by a CA)\n4  Client <-> Server  Key Exchange    (agree a shared session key)\n5  Client <-> Server  Finished        (switch to encrypted symmetric traffic)</code><br>"
                 "One of these steps is where the <b>server proves who it is</b> &mdash; it presents something "
                 "signed by a certificate authority that the client validates against its trust store. Name "
                 "that step's message.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{server_WORD}</code> &mdash; the one-word message name, lowercase "
                 "(e.g. <code>FLAG{server_hello}</code> for step 2).",
        "flag": "FLAG{server_certificate}",
        "points": 125,
        "notes": [
            ("What the handshake achieves", "Three things before any data: agree on a cipher (Hellos), authenticate the server (Certificate), and establish a shared symmetric session key without ever sending it in the clear (Key Exchange, e.g. ECDHE). Then both sides switch to fast symmetric encryption for the actual traffic."),
            ("The certificate is the identity", "The server's <b>Certificate</b> binds its domain name to a public key and is signed by a Certificate Authority your client already trusts. The client checks the signature chain, the name, and the expiry. This is the PKI trust layer &mdash; it's what stops you talking to an impostor. A bad or mismatched cert is exactly the browser warning users are tempted to click through."),
            ("Hybrid in action", "TLS is the textbook hybrid system: asymmetric crypto (the cert and key exchange) authenticates and bootstraps a shared secret, then symmetric crypto encrypts the session. That's why both families from the previous challenge matter &mdash; neither does the whole job alone."),
            ("Key tools", "<code>openssl s_client -connect host:443</code> shows the cert chain &nbsp;&middot;&nbsp; <code>curl -v https://host</code> &nbsp;&middot;&nbsp; Wireshark dissects the handshake (ClientHello/ServerHello/Certificate) &nbsp;&middot;&nbsp; browser padlock &rarr; certificate details"),
        ],
    },
    {
        "id": 69, "title": "69 · Name That Hash",
        "category": "Hashing", "module": "security",
        "skill": "Identifying a hash algorithm by digest length",
        "story": "A hash is a fixed-length fingerprint of data, and each algorithm has a <b>fixed output "
                 "length</b> &mdash; so you can often name the algorithm just by counting hex characters:<br><br>"
                 "<code class='block-code'>MD5      128 bits = 32 hex characters\nSHA-1    160 bits = 40 hex characters\nSHA-256  256 bits = 64 hex characters</code><br>"
                 "You pulled this digest from a file-integrity manifest:<br><br>"
                 "<code class='block-code'>9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08</code><br>"
                 "Count the hex characters and name the algorithm that produces that length.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{ALGO_N_hex}</code> &mdash; the algorithm (<code>md5</code>, "
                 "<code>sha1</code> or <code>sha256</code>) and the hex length (e.g. <code>FLAG{md5_32_hex}</code>).",
        "flag": "FLAG{sha256_64_hex}",
        "points": 125,
        "notes": [
            ("Length names the algorithm", "Output length is fixed per algorithm: MD5 32 hex, SHA-1 40, SHA-256 64, SHA-512 128. Counting characters is the quickest first guess for an unknown hash &mdash; it narrows it before you reach for a tool. (Length alone can't distinguish same-length algorithms, but it rules most out.)"),
            ("MD5 and SHA-1 are broken", "MD5 and SHA-1 are still <i>seen</i> everywhere but must not be trusted for security: practical collisions exist, so an attacker can craft two different inputs with the same hash. Use SHA-256 or better for integrity and signatures. Finding MD5 in a new design is a finding."),
            ("Why it matters", "You meet hashes constantly: file-integrity manifests, password storage, Git commit IDs, malware IOCs. Recognising the algorithm tells you how much to trust it and which cracking/lookup approach fits. Tools like <code>hashid</code> and hashcat's modes start from exactly this length-and-shape guess."),
            ("Key tools", "<code>md5sum</code> / <code>sha1sum</code> / <code>sha256sum</code> &nbsp;&middot;&nbsp; <code>hashid</code> or <code>hash-identifier</code> &nbsp;&middot;&nbsp; <code>echo -n &lt;hash&gt; | wc -c</code> to count &nbsp;&middot;&nbsp; hashcat <code>-m</code> modes map to algorithms"),
        ],
    },
    {
        "id": 70, "title": "70 · Hashing Isn't Encryption",
        "category": "Concepts", "module": "security",
        "skill": "Understanding that hashing is one-way, unlike encryption",
        "story": "A teammate says 'let's just encrypt the passwords with SHA-256.' That sentence has a bug "
                 "in it. Consider how a hash behaves:<br><br>"
                 "<code class='block-code'>hash(\"hunter2\")  ->  f52fbd...c9  (same output every time)\nhash(\"hunter2\")  ->  f52fbd...c9  (identical again)\nThere is NO key, and NO function that turns f52fbd...c9 back into \"hunter2\".</code><br>"
                 "Encryption is reversible <i>with a key</i>; hashing has <b>no key</b> and <b>cannot be "
                 "reversed</b> &mdash; you can only hash a guess and compare. What is the one property of a "
                 "hash that this describes: that it only goes forward and can't be undone?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{hash_is_HYPHENATED}</code> &mdash; the property as two words "
                 "joined by a hyphen (e.g. a reversible process would be <code>FLAG{hash_is_two-way}</code>).",
        "flag": "FLAG{hash_is_one-way}",
        "points": 100,
        "notes": [
            ("One-way by design", "A cryptographic hash is deterministic (same input &rarr; same output) but <b>one-way</b>: there's no key and no inverse. You can't compute the input from the digest &mdash; you can only hash candidate inputs and check for a match. That's the whole point, and it's why 'decrypt this hash' is a contradiction."),
            ("Hash vs encrypt vs encode", "<b>Encoding</b> (Base64) is reversible with no secret &mdash; not security. <b>Encryption</b> is reversible <i>with a key</i> &mdash; for confidentiality. <b>Hashing</b> is not reversible at all &mdash; for integrity and for verifying a secret without storing it. Mixing these up is one of the most common beginner errors."),
            ("How passwords really get stored", "You don't encrypt passwords &mdash; you store a <b>salted</b> hash with a slow algorithm (bcrypt, scrypt, Argon2) and verify by hashing the attempt. Fast hashes like plain SHA-256 are crackable at billions/sec; the salt stops precomputed rainbow tables; the slowness stops bulk guessing. 'Cracking' a hash is guessing, not reversing."),
            ("Why it matters", "The one-way property is why a stolen hash database isn't instantly a password database &mdash; and why weak or unsalted hashing undoes that protection. Knowing hashing can't be reversed (only guessed against) shapes how you store secrets and how you assess a breach."),
        ],
    },
    {
        "id": 71, "title": "71 · Detect or Block",
        "category": "Network Defense", "module": "security",
        "skill": "Distinguishing an IDS from an IPS by where it sits",
        "story": "Two defensive devices, one key difference &mdash; <b>where they sit</b> and what they can do:<br><br>"
                 "<code class='block-code'>IDS  Intrusion DETECTION System — watches a copy of the traffic\n     (a SPAN/mirror port). Sees everything, alerts on bad traffic,\n     but is OUT of band — it cannot stop a packet.\nIPS  Intrusion PREVENTION System — sits INLINE, in the traffic path.\n     Every packet passes through it, so it can DROP a malicious one\n     before it reaches the target.</code><br>"
                 "Incident note:<br><br>"
                 "<code class='block-code'>A known-exploit packet was sent to the web server. The security\nappliance it passed THROUGH matched the signature and DROPPED the\npacket inline — the server never received it.</code><br>"
                 "A device that sits in the traffic path and <i>drops</i> the packet is which of the two?<br><br>"
                 "<b>Flag format:</b> <code>FLAG{inline_block_WORD}</code> &mdash; <code>ids</code> or "
                 "<code>ips</code> (e.g. <code>FLAG{inline_block_ids}</code>).",
        "flag": "FLAG{inline_block_ips}",
        "points": 125,
        "notes": [
            ("IDS watches, IPS blocks", "An <b>IDS</b> gets a copy of traffic (mirror/SPAN) and raises alerts &mdash; it's out of band, so it can detect but never stop. An <b>IPS</b> sits inline on the wire, so every packet flows through it and it can drop or reset a malicious one in real time. Same detection engine; the difference is placement and power."),
            ("Where they sit", "Out-of-band (IDS) can't add latency or break traffic if it fails, but can only warn. Inline (IPS) can prevent, but a bad rule or a failure can block legitimate traffic &mdash; so IPS rules are tuned carefully and 'fail-open' vs 'fail-closed' is a real decision. A firewall is also inline but filters by rules (ports/addresses) rather than attack signatures."),
            ("Firewall vs IDS/IPS", "A <b>firewall</b> decides what's allowed by policy (this port, that address). An <b>IDS/IPS</b> inspects the <i>content</i> of allowed traffic for attacks. Modern NGFWs fold IPS in. Think of the firewall as the door and the IPS as the guard inspecting what comes through it."),
            ("Key tools", "Snort / Suricata run as either IDS or IPS depending on deployment &nbsp;&middot;&nbsp; Zeek for rich network monitoring &nbsp;&middot;&nbsp; a SPAN/TAP feeds an IDS &nbsp;&middot;&nbsp; inline bridge/routed mode makes it an IPS &nbsp;&middot;&nbsp; alerts flow to a SIEM"),
        ],
    },
]


CHALLENGES += [
    # 72-75: OT / ICS Fundamentals. Restored from c23bfad (removed in 925d673);
    # renumbered from 33-36, which the networking track now occupies.
    {
        "id": 72, "title": "72 · Reading Modbus",
        "category": "Industrial Protocols", "module": "ot",
        "skill": "Interpreting Modbus/TCP traffic",
        "story": "This is an HMI polling a PLC — the most ordinary traffic in a plant. Your job is to learn "
                 "to read it.<br><br>"
                 "Download <a href='/files/modbus_poll.pcap'>modbus_poll.pcap</a>. Most of it is a repeated "
                 "<i>Read Holding Registers</i> loop. One exchange is different: a device-identification "
                 "request whose response carries a string. That string is the flag.<br><br>"
                 "Notice what you <b>don't</b> see anywhere in this capture: any authentication at all.",
        "flag": "FLAG{modbus_has_no_authentication}",
        "points": 200,
        "notes": [
            ("How Modbus/TCP is framed", "A 7-byte MBAP header (transaction ID, protocol ID, length, unit ID) followed by a PDU: one function code plus its data. Function <code>0x03</code> reads holding registers, <code>0x01</code> reads coils, <code>0x05</code> writes a single coil, <code>0x06</code> writes a single register. Wireshark dissects TCP port 502 automatically, so the function codes are readable without any manual decoding."),
            ("Designed in 1979, with no security", "Modbus has no authentication, no authorisation, no encryption and no integrity checking. Any host that can reach port 502 can issue any command, and the PLC will carry it out — not because it is misconfigured, but because the protocol has no concept of a credential. Security has to come entirely from the network around it."),
            ("Real-world context", "Modbus still runs an enormous amount of industrial plant, power distribution and building management. You cannot patch the protocol, so defence is architectural: segmentation into Purdue-model zones, a conduit through a firewall or data diode, strict allow-lists of which hosts may talk to which PLCs, and passive monitoring that alerts on any unexpected function code."),
            ("Key tools", "Wireshark's <code>modbus</code> dissector &nbsp;·&nbsp; <code>tshark -Y 'modbus'</code> &nbsp;·&nbsp; <code>-e modbus.func_code -e modbus.reference_num</code> as fields &nbsp;·&nbsp; the <code>pymodbus</code> library &nbsp;·&nbsp; <code>plcscan</code>, and Nmap's <code>modbus-discover</code> script"),
        ],
    },
    {
        "id": 73, "title": "73 · The Coil That Opened a Breaker",
        "category": "Industrial Protocols", "module": "ot",
        "skill": "Recognising an unauthenticated control-write attack",
        "story": "At 05:13 a breaker on BUS-2 opened and 1,180 kW of load was shed. No operator touched it."
                 "<br><br>"
                 "Download <a href='/files/modbus_write.pcap'>modbus_write.pcap</a> and "
                 "<a href='/files/breaker_alarm.log'>breaker_alarm.log</a>. An external address wrote "
                 "directly to a coil and the PLC simply obeyed. Correlate the write in the capture with the "
                 "alarm journal and read the acknowledgement token.",
        "flag": "FLAG{coil_forced_breaker_opened}",
        "points": 250,
        "notes": [
            ("Read is reconnaissance, write is impact", "The attacker reads coils first to learn the current state, then issues <b>Write Single Coil</b> (function <code>0x05</code>, value <code>0xFF00</code> for ON) and re-reads to confirm the change took effect. That read-write-verify pattern is the signature of someone manipulating a process rather than merely observing it — and it is the point at which a network intrusion becomes a physical event."),
            ("Why correlation matters", "The capture proves a command was sent; the alarm journal proves the plant <i>moved</i>. Neither alone is the whole story — an IT analyst sees a packet, an operator sees a breaker trip. Incident response in OT only works when both timelines are laid side by side, which is why timestamp discipline across IT and OT systems is a prerequisite."),
            ("Real-world context", "This is the mechanism behind the 2015 and 2016 Ukrainian grid attacks, where attackers operated breakers through legitimate control protocols. No exploit and no malware on the PLC were required — only reachability. That is why 'can this host reach port 502?' is the single most important question in an OT network review."),
            ("Key tools", "<code>tshark -Y 'modbus.func_code==5'</code> isolates coil writes &nbsp;·&nbsp; Wireshark &rarr; <i>Statistics &gt; Conversations</i> to spot an unexpected peer &nbsp;·&nbsp; Zeek with industrial protocol parsers &nbsp;·&nbsp; passive OT monitoring (Nozomi, Claroty, Dragos) alerts on first-seen write commands"),
        ],
    },
    {
        "id": 74, "title": "74 · Telnet to a PLC",
        "category": "OT Access", "module": "ot",
        "skill": "Recovering credentials from legacy cleartext protocols",
        "story": "A PLC gateway still exposes Telnet. Someone logged into it from an external address, and "
                 "the whole session — username, password, everything after — crossed the network in the "
                 "clear.<br><br>"
                 "Download <a href='/files/plc_telnet.pcap'>plc_telnet.pcap</a>. Telnet sends each keystroke "
                 "in its own packet, so you will need to reassemble the conversation. The session key the "
                 "gateway issued on success is the flag.",
        "flag": "FLAG{telnet_to_a_plc_in_2026}",
        "points": 225,
        "notes": [
            ("Telnet is a plaintext terminal", "Telnet predates any notion of transport security: every keystroke and every byte of output travels unencrypted. Because it sends character-by-character rather than line-by-line, a password appears as a column of one-byte packets — invisible to a per-packet grep, obvious the moment you reassemble the stream."),
            ("Why it is still running", "A PLC or gateway may have a 20-year service life, a vendor that no longer exists, and a maintenance window measured in minutes per year. 'Just turn Telnet off' can mean a firmware upgrade that voids certification or a process shutdown — so the honest mitigation is usually compensating controls: a jump host, strict allow-lists, and monitoring for any connection to port 23."),
            ("Real-world context", "Shodan returns large numbers of internet-exposed industrial devices speaking Telnet, FTP and SNMPv1. The same reassembly technique recovers FTP and POP3 credentials, SNMP community strings, and unencrypted HTTP basic-auth headers. Finding one of these on an internal network is a finding in its own right, before anyone exploits it."),
            ("Key tools", "Wireshark &rarr; <b>Follow &gt; TCP Stream</b> &nbsp;·&nbsp; <code>tshark -qz follow,tcp,ascii,0</code> &nbsp;·&nbsp; the <code>telnet</code> dissector reassembles keystrokes &nbsp;·&nbsp; <code>nmap -p23 --script telnet-encryption</code> &nbsp;·&nbsp; replace with SSH, or front it with a bastion"),
        ],
    },
    {
        "id": 75, "title": "75 · Safety Outranks Uptime",
        "category": "OT Risk", "module": "ot",
        "skill": "Applying the SRP triad to an OT change decision",
        "story": "IT security optimises for <b>confidentiality first</b>. OT does not. In a plant the "
                 "ordering is <b>Safety &rarr; Reliability &rarr; Performance</b> — the SRP triad — because "
                 "the worst outcome here isn't a data breach, it's someone getting hurt.<br><br>"
                 "Download <a href='/files/hmi_station.conf'>hmi_station.conf</a>. Read the change-control "
                 "and interlock sections, and note how many findings this one file contains "
                 "(<code>auth = none</code>, <code>allow_from = 0.0.0.0/0</code>, never patched). The "
                 "<code>srp_precedence</code> value states the ordering — that's the flag.",
        "flag": "FLAG{safety_outranks_uptime}",
        "points": 275,
        "notes": [
            ("Why the triad inverts in OT", "IT protects information: confidentiality, integrity, availability. OT protects a physical process, where availability and integrity come first because the failure mode is a release, a fire or an injury — not a disclosure. Taking a running plant offline 'to be safe' can itself be the unsafe action, which is why patching habits that are obvious in IT are genuinely wrong here."),
            ("Interlocks are not obstacles", "An interlock exists to make a dangerous state physically unreachable. Bypassing an overpressure trip to hit a production target trades <b>Safety</b> for <b>Performance</b> — an inversion of the ordering, and never a decision an individual operator is authorised to make. Hence <code>bypass_requires = two-person authorization</code>: the control is procedural because the consequence is physical."),
            ("Reading this file as an assessor", "Four findings sit in plain sight: <code>auth = none</code> on a writable control protocol, <code>allow_from = 0.0.0.0/0</code> so any plant host may command it, <code>patch_window = none</code>, and an unauthenticated write path to equipment with real-world effects. Note that the first is a property of Modbus itself — the <i>fixable</i> finding is the reachability, which is why segmentation does the heavy lifting."),
            ("Real-world context", "This framing drives IEC 62443 zones and conduits, the Purdue model, and why OT change control is deliberately slow. It is also why safety instrumented systems (SIS) are kept physically separate from the control network: so that compromising the DCS still cannot defeat the layer whose only job is to prevent harm."),
        ],
    },
]


CHALLENGES += [
    # 76-81: Steganography & Hidden Data. Built 2026-12-20 to cover the technique
    # six theme-CTF rooms rely on and no guide taught. 76-78 carry their payload
    # inline; 79-81 use artifacts from challenge_files/generate.py.
    {
        "id": 76, "title": "76 \u00b7 The Note That Reads Like Nothing",
        "category": "Text Stego", "module": "stego",
        "skill": "Recovering a payload from zero-width characters",
        "story": "A note reaches an operator at <code>plant.local</code>. It reads like small talk, "
                 "but the file is larger than its words account for and it survives being pasted "
                 "between chat apps unchanged.<br><br>"
                 "The run below sits between two words. It is built from exactly two invisible "
                 "characters: <code>U+200B</code> (zero-width space) and <code>U+200C</code> "
                 "(zero-width non-joiner). Treat one as a 0 bit and the other as a 1 bit, eight bits "
                 "to a character, and stop at the null byte.<br><br>"
                 "<code class='block-code'>Hope the move went smoothly. Ask your aunt\u200b\u200c\u200c\u200b\u200b\u200b\u200b\u200c\u200b\u200c\u200c\u200c\u200b\u200b\u200b\u200b\u200b\u200b\u200c\u200b\u200c\u200c\u200b\u200c\u200b\u200b\u200c\u200c\u200b\u200c\u200c\u200c\u200b\u200b\u200c\u200c\u200b\u200c\u200c\u200c\u200b\u200b\u200c\u200c\u200b\u200c\u200b\u200b\u200b\u200b\u200c\u200c\u200b\u200b\u200b\u200c\u200b\u200b\u200b\u200b\u200b\u200b\u200b\u200babout the spare key.</code><br>"
                 "Copy that line into a tool that shows code points &mdash; the characters are there, "
                 "they simply do not draw.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{xx-nnnn}</code>",
        "flag": "FLAG{ap-7741}",
        "points": 150,
        "notes": [
            ("Two states is all a channel needs", "Steganography does not require a special file format. Any channel that can carry two distinguishable states can carry a payload: a pair of invisible code points, upper versus lower case, one space versus two, even the gap between packets. The carrier only has to look ordinary to whoever is reading it for sense."),
            ("Why zero-width characters are the favourite", "They are legal Unicode, they render as nothing, and they survive copy-paste through chat clients, ticketing systems, documents and email &mdash; anything that preserves Unicode rather than stripping to ASCII. That makes them equally useful for smuggling data out and for watermarking a document so a leak can be traced back to the person it was issued to."),
            ("How to see them", "Any hex or code-point view exposes them instantly. In Python, <code>[hex(ord(c)) for c in text]</code> shows the run. On the command line <code>hexdump -C</code> does the same. The giveaway before you look is a size or character count that does not match the visible text."),
            ("Key tools", "<code>python3</code> with <code>ord()</code> / <code>unicodedata</code> &nbsp;&middot;&nbsp; CyberChef's <i>Escape Unicode Characters</i> &nbsp;&middot;&nbsp; <code>hexdump -C</code> &nbsp;&middot;&nbsp; an editor with \u201cshow invisibles\u201d &nbsp;&middot;&nbsp; for defence, normalise or strip non-printing code points on input"),
        ],
    },
    {
        "id": 77, "title": "77 \u00b7 The Press Sheet",
        "category": "Text Stego", "module": "stego",
        "skill": "Reading a payload carried in letter case",
        "story": "A press sheet came back from the typist looking broken. Management assumed a faulty "
                 "shift key and sent it out anyway. The author had insisted, in writing, that nothing "
                 "be corrected.<br><br>"
                 "Ignore the words. Walk the letters in order and read the <b>case</b>: a capital is a "
                 "1 bit, a lowercase letter is a 0 bit. Eight bits to a character, stop at the null "
                 "byte. Spaces and punctuation are not letters &mdash; skip them.<br><br>"
                 "<code class='block-code'>tHE LabEl pREss ShEeT CAmE Back FrOM tHe tYPist looKIng BRokEN so mAnaGEMenT assumed a faulty shift key and sent it out regardless even though he had insisted in writing that nothing whatever be corrected</code><br><br>"
                 "<b>Flag format:</b> <code>FLAG{xxx-nnnn}</code>",
        "flag": "FLAG{rev-0319}",
        "points": 175,
        "notes": [
            ("The payload is the formatting, not the text", "Here the words are the cover and the capitalisation is the message. A reviewer reading for meaning sees a typo-ridden document; a reviewer reading the <i>shape</i> of it sees a bitstream. This is why \u201cit reads fine\u201d is not a review of whether a document carries data."),
            ("Capacity and its limits", "One letter carries one bit, so eight letters carry a single character. That is a low rate &mdash; this paragraph needs over seventy letters to hide nine characters &mdash; but it needs no attachment, no special encoding and no tooling at the far end. Low-capacity channels are the hardest to notice for exactly that reason."),
            ("Where the trail stops being subtle", "Nothing automated flags odd capitalisation, but a human proofreader does. That tension is the point: the payload survives only as long as nobody is allowed to \u201ctidy\u201d the file, which is why the author insisted it ship uncorrected. Run a formatter or a sentence-case fixer over this and the message is destroyed."),
            ("Key tools", "A three-line loop over <code>str.isupper()</code> is the whole decoder &nbsp;&middot;&nbsp; CyberChef can do it with <i>Fork</i> and conditionals &nbsp;&middot;&nbsp; for defence, normalising case on ingest removes the channel entirely &mdash; at the cost of the document's real formatting"),
        ],
    },
    {
        "id": 78, "title": "78 \u00b7 Read It Downwards",
        "category": "Text Stego", "module": "stego",
        "skill": "Spotting an acrostic / null cipher",
        "story": "Seven lines of sleeve notes. The label never printed an author credit, and the writer "
                 "claimed he signed everything \u2014 just never where anyone looked.<br><br>"
                 "<code class='block-code'>Heavy brass on the chorus, mixed too hot for the room\n"
                 "And the second verse never made the pressing at all\n"
                 "Later the engineer swore he cut it in one take\n"
                 "Vinyl remembers what the paperwork forgot\n"
                 "After closing, the stall keeper counted the sleeves twice\n"
                 "Regret is a cheap rhyme and he never once used it\n"
                 "Dust on the run-out groove spells more than a date</code><br><br>"
                 "Read the first letter of each line, top to bottom. That is the name he signed.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{name}</code>, lowercase",
        "flag": "FLAG{halvard}",
        "points": 125,
        "notes": [
            ("The oldest trick in the book, and still effective", "An acrostic &mdash; historically a <b>null cipher</b> &mdash; hides a message in the position of ordinary words rather than in their content. Every character of the cover text is real language, so there is no encoding to detect, no unusual byte, and no size anomaly. Only the reading order is secret."),
            ("Why automated detection struggles", "Statistical stego detection looks for distributions that do not fit the carrier: odd pixel noise, unusual code points, impossible compression ratios. A null cipher produces none of those, because the carrier <i>is</i> a legitimate document. Catching one generally needs a human who is suspicious of the format, or a tool that brute-forces reading orders and tests the output against a dictionary."),
            ("Variants worth recognising", "First letter of each line is the classic, but the same idea runs on the first word of each sentence, the last letter of each paragraph, every <i>n</i>th word, or the first letter after each punctuation mark. When you suspect one and the obvious reading fails, change the stride before you abandon the theory."),
            ("Key tools", "No tool required &mdash; but <code>cut -c1</code> or <code>awk '{print substr($0,1,1)}'</code> reads a first-letter acrostic straight out of a file &nbsp;&middot;&nbsp; CyberChef's <i>Extract</i> operations help on larger texts &nbsp;&middot;&nbsp; for longer documents, script the common strides and eyeball the output"),
        ],
    },
    {
        "id": 79, "title": "79 \u00b7 One Frame, Twenty Minutes",
        "category": "Image Stego", "module": "stego",
        "skill": "Extracting an LSB payload from an image",
        "story": "A corridor camera looped a single still for twenty minutes. The frame looks like any "
                 "other frame &mdash; because nothing in it changed by more than one unit.<br><br>"
                 "Download <a href='/files/corridor_still.png'>corridor_still.png</a>. The message is in "
                 "the <b>least significant bit of the red channel</b>, read pixel by pixel left to right "
                 "and top to bottom, eight bits to a character, stopping at a null byte.<br><br>"
                 "It is a 24&times;12 RGB PNG with no filtering, so the pixel data decompresses straight "
                 "to rows of <code>RGB</code> triples.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{xxxxx-xx}</code>",
        "flag": "FLAG{vault-b2}",
        "points": 200,
        "notes": [
            ("Why the bottom bit is free real estate", "In an 8-bit channel the least significant bit changes the value by 1 in 256. That is below the threshold at which an eye distinguishes two shades, and well inside the noise of any real camera sensor. An image with every red LSB rewritten looks identical to the original, which is why LSB is the first technique anyone reaches for."),
            ("It only works on lossless formats", "PNG, BMP and uncompressed TIFF preserve exact pixel values, so the payload survives. JPEG does not: it quantises in the frequency domain and throws away precisely the low-order detail the payload lives in. Save an LSB-stego PNG as JPEG and the message is gone &mdash; which is also a cheap sanitisation control."),
            ("Detecting it", "You do not find LSB stego by looking; you find it statistically. Natural images have correlated low-order bits, and a payload makes them look random. Chi-square and RS analysis flag that, and a bit-plane view makes a payload visible as structure in a plane that should be noise. The practical control on a sensitive network is to re-encode or strip images on egress rather than to try to detect every case."),
            ("Key tools", "<code>zsteg</code> names this exact case <code>b1,r,lsb,xy</code> &nbsp;&middot;&nbsp; <code>stegsolve</code> for bit-plane browsing &nbsp;&middot;&nbsp; <code>steghide</code> for password-protected payloads &nbsp;&middot;&nbsp; Python with <code>Pillow</code>, or <code>zlib</code> plus <code>struct</code> for a dependency-free decode"),
        ],
    },
    {
        "id": 80, "title": "80 \u00b7 Louder Than It Should Be",
        "category": "Audio Stego", "module": "stego",
        "skill": "Extracting an LSB payload from 16-bit PCM audio",
        "story": "An unlisted cassette, transferred to WAV by the estate. One loop, a bassline, and more "
                 "hiss than a recording this quiet has any business carrying.<br><br>"
                 "Download <a href='/files/four_track.wav'>four_track.wav</a> &mdash; 16-bit mono PCM at "
                 "8&nbsp;kHz. Take the <b>least significant bit of every sample</b>, in order, eight bits "
                 "to a character, and stop at the null byte.<br><br>"
                 "Python's <code>wave</code> module reads the frames in about four lines; "
                 "<code>struct</code> unpacks them as signed 16-bit little-endian.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{xxxx-nn}</code>",
        "flag": "FLAG{loop-44}",
        "points": 225,
        "notes": [
            ("Audio is a high-capacity carrier", "Flipping the bottom bit of a 16-bit sample shifts the level by one part in 32,768 &mdash; far below audibility, and below the noise floor of any analogue transfer. At 8&nbsp;kHz mono that is 1,000 bytes of payload per second of audio; at CD rates in stereo it is over 11&nbsp;kB per second. Capacity is why audio and video are attractive carriers."),
            ("Sample width is the thing to check first", "The technique depends on the container being uncompressed PCM. 16-bit is the common case, but 8-bit samples make a one-unit change 256 times more audible, and 24-bit hides a payload even better. Compressed formats &mdash; MP3, AAC, Opus &mdash; destroy the low-order bits the same way JPEG does, so a payload does not survive the conversion."),
            ("Hearing is not detecting", "As with images, detection is statistical rather than perceptual: the LSB sequence of natural audio is not uniformly random, and a payload makes it so. A spectrogram will not show LSB stego at all &mdash; though it is exactly how you would spot a <i>different</i> trick, an image or text drawn into the frequency domain, which is worth checking whenever audio is the carrier."),
            ("Key tools", "Python's <code>wave</code> plus <code>struct</code>, no dependencies &nbsp;&middot;&nbsp; <code>Audacity</code> for waveform and spectrogram views &nbsp;&middot;&nbsp; <code>sox</code> for format conversion and stats &nbsp;&middot;&nbsp; <code>steghide</code> supports WAV &nbsp;&middot;&nbsp; <code>sonic-visualiser</code> for spectrogram work"),
        ],
    },
    {
        "id": 81, "title": "81 \u00b7 Past the End Marker",
        "category": "File Structure", "module": "stego",
        "skill": "Finding data appended beyond a file's end marker",
        "story": "A scanned record sleeve from a bootleg stall. It opens correctly in every viewer and "
                 "the image is exactly what it claims to be &mdash; but the file is longer than the image "
                 "it contains.<br><br>"
                 "Download <a href='/files/sleeve_scan.png'>sleeve_scan.png</a>. A PNG ends at its "
                 "<code>IEND</code> chunk; every byte after that is ignored by decoders and carried along "
                 "by every copy. Read what was appended, and take the catalogue value it names.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{xxxxxx-nn}</code>",
        "flag": "FLAG{sleeve-12}",
        "points": 125,
        "notes": [
            ("Decoders stop reading; files do not stop existing", "Most formats declare their own end: PNG has <code>IEND</code>, JPEG has the <code>FFD9</code> end-of-image marker, GIF has <code>3B</code>. A decoder stops there and renders a perfectly valid image. The operating system still stores whatever follows, and every copy, upload and email carries it along untouched."),
            ("The polyglot version of the same trick", "Because ZIP's index sits at the <i>end</i> of the archive, a PNG with a ZIP appended is simultaneously a valid image and a valid archive &mdash; open it in a viewer and it is a picture, rename it <code>.zip</code> and it unpacks. That is the classic CTF polyglot, and the same property makes appended archives a real delivery technique."),
            ("This one is easy to catch", "Unlike LSB, appended data needs no statistics to find. The file size will not match the image dimensions, <code>binwalk</code> reports embedded signatures, and <code>strings</code> prints the payload if it is text. Any honest file-integrity check notices it. It survives because nobody looks, not because it hides well."),
            ("Key tools", "<code>binwalk</code> &nbsp;&middot;&nbsp; <code>strings</code> &nbsp;&middot;&nbsp; <code>xxd</code> / <code>hexdump -C</code> to find the marker &nbsp;&middot;&nbsp; <code>foremost</code> and <code>bulk_extractor</code> to carve embedded files &nbsp;&middot;&nbsp; <code>exiftool</code> reports trailing data &nbsp;&middot;&nbsp; re-encoding an image on upload strips it"),
        ],
    },
]

CHALLENGES += [
    # 82-87: API Security. Built 2026-12-29 alongside the Undocumented theme CTF,
    # which assumes every idea in this track. All data is inline -- no artifacts,
    # no /files/ downloads. The evidence here is deliberately NOT the same data as
    # the theme CTF's: a student who has played it still has to do the work.
    {
        "id": 82, "title": "82 \u00b7 Whose Object Is It",
        "category": "Object Authorization", "module": "api",
        "skill": "Spotting broken object-level authorization (BOLA)",
        "story": "An API is a filing cabinet with a clerk in front of it. Authentication asks who you "
                 "are; <b>object-level authorization</b> asks, for every single record you reach for, "
                 "whether it is yours. Miss it on one handler and the clerk hands over anybody's file "
                 "to anyone who knows how to ask.<br><br>"
                 "Six probes were run against a parcel API with one bearer token, belonging to "
                 "<code>cus-2210</code>. The <code>customer</code> column is the account named in the "
                 "response body, not the account that asked.<br><br>"
                 "<code class='block-code'>probe  request                                       status  customer\n"
                 "pb-01  GET /v2/parcels/41802                         200     cus-2210\n"
                 "pb-02  GET /v2/parcels/41877                         403     \u2014\n"
                 "pb-03  GET /v2/parcels/41802/receipt?ref=RCP-9C14D2  200     cus-2210\n"
                 "pb-04  GET /v2/parcels/41877/receipt?ref=RCP-2E70B8  200     cus-6903\n"
                 "pb-05  GET /v2/riders/2210                           200     cus-2210\n"
                 "pb-06  GET /v2/riders/5544                           403     \u2014</code><br>"
                 "The <code>RCP-</code> reference is printed on the shipping label and shown on the "
                 "public tracking page, because support staff need customers to read one out over the "
                 "phone. It was never meant to be a credential.<br><br>"
                 "Name the customer whose record came back to the wrong caller.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{cus-nnnn}</code>",
        "flag": "FLAG{cus-6903}",
        "points": 100,
        "notes": [
            ("What BOLA is", "Broken Object Level Authorization is first on the OWASP API Security Top 10 because it is both the most common API flaw and the cheapest to exploit: no tooling, no payload, just a different number in the URL. The server authenticated you correctly and then failed to ask the second question &mdash; whether this particular object belongs to you."),
            ("It hides behind the second identifier", "The pattern to recognise is a handler that enforces ownership on the obvious identifier and ignores a secondary one: a reference, a slug, an export id, a share link, an invoice number. The check lives on the parcel id, so the parcel id is safe; the receipt is served by reference, and nothing checks who owns a reference. A 403 on one route tells you nothing about the next."),
            ("Why it survives review", "Nothing looks wrong. The route list is sensible, the authentication works, the test suite passes because it only ever tests a caller fetching their own record, and the flaw is invisible in a scan that does not hold two accounts at once. Finding it needs exactly that: two accounts, and every handler tried with each other's identifiers."),
            ("Key tools", "Any intercepting proxy &mdash; <code>Burp Suite</code> (Autorize extension) or <code>OWASP ZAP</code> &mdash; replays one account's requests with the other's session &nbsp;&middot;&nbsp; <code>curl</code> with two tokens in two shell variables is enough &nbsp;&middot;&nbsp; for defence, centralise the ownership check in the data layer rather than per handler, and use unguessable identifiers as defence in depth, never as the control itself"),
        ],
    },
    {
        "id": 83, "title": "83 \u00b7 The Route Nobody Documented",
        "category": "API Inventory", "module": "api",
        "skill": "Diffing a published spec against the live route table",
        "story": "You cannot secure, test or rate limit a route you do not know exists. The published "
                 "specification is the inventory everybody trusts and the one most likely to be wrong, "
                 "because it is maintained by hand while the gateway is maintained by deployments.<br><br>"
                 "Here is the specification a courier platform publishes to its partners:<br><br>"
                 "<code class='block-code'>operation       method  path\n"
                 "list_parcels    GET     /v2/parcels\n"
                 "get_parcel      GET     /v2/parcels/{id}\n"
                 "create_parcel   POST    /v2/parcels\n"
                 "get_receipt     GET     /v2/parcels/{id}/receipt\n"
                 "get_rider       GET     /v2/riders/{id}\n"
                 "update_rider    PATCH   /v2/riders/{id}</code><br>"
                 "And here is what the gateway is actually serving, sorted by upstream service rather "
                 "than by path, which is why nobody ever noticed:<br><br>"
                 "<code class='block-code'>route    method  path                        upstream     hits/24h\n"
                 "rt-0041  GET     /v2/parcels                 parcel-api     14,208\n"
                 "rt-0042  POST    /v2/parcels                 parcel-api      5,119\n"
                 "rt-0043  POST    /v2/parcels/{id}/relabel    label-svc         860\n"
                 "rt-0044  GET     /v2/parcels/{id}            parcel-api     38,440\n"
                 "rt-0045  GET     /v2/parcels/{id}/receipt    parcel-api      7,702\n"
                 "rt-0046  GET     /healthz                    platform       86,400\n"
                 "rt-0047  GET     /v2/riders/{id}             rider-api      29,615\n"
                 "rt-0048  PATCH   /v2/riders/{id}             rider-api       1,904</code><br>"
                 "<code>/healthz</code> is a platform probe: the load balancer is its only caller, and "
                 "it sits outside the product specification on purpose. Find the business route that "
                 "answers in production and appears in no specification.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{rt-nnnn}</code>",
        "flag": "FLAG{rt-0043}",
        "points": 100,
        "notes": [
            ("Shadow endpoints are the default state", "Every API accumulates them: a route shipped for a pilot and never withdrawn, an old version kept alive for one mobile release that never aged out, an internal tool exposed through the same gateway as the product. They skip the controls everything else gets, because the controls are applied from the spec and the spec does not mention them."),
            ("Diff on method and path together", "A route can be undocumented in two directions, and only one of them is a finding. A documented operation with no gateway row is dead weight in the spec; a live route with no spec entry is attack surface. The same path with an extra verb is the sneakiest case of all, which is the next topic."),
            ("Where the real inventory lives", "Derive it from the things that cannot lie: the gateway or ingress configuration, the framework's own route table (<code>flask routes</code>, <code>rails routes</code>, <code>django-admin show_urls</code>), and the access logs, which also tell you what is still being called. Then treat the published spec as a claim to be checked against that, rather than as the inventory itself."),
            ("Key tools", "<code>kiterunner</code> and <code>ffuf</code> for discovering routes a spec omits &nbsp;&middot;&nbsp; <code>schemathesis</code> drives a spec against the live service and reports the drift &nbsp;&middot;&nbsp; <code>mitmproxy</code> or the gateway's own access log to see what is really being called &nbsp;&middot;&nbsp; generate the spec from the code in CI so the two cannot diverge silently"),
        ],
    },
    {
        "id": 84, "title": "84 \u00b7 Fields You Did Not Send",
        "category": "Mass Assignment", "module": "api",
        "skill": "Recognising mass assignment in an update handler",
        "story": "A handler that writes whatever keys arrive in the request body is a handler that lets "
                 "the caller decide which columns they may edit. Frameworks make this a one-liner, "
                 "which is why it keeps happening: <code>record.update(**body)</code> is shorter than "
                 "an allowlist, and it works perfectly until somebody sends a field the form never "
                 "showed them.<br><br>"
                 "<code>PATCH /v2/riders/{id}</code> does exactly that. The rider model:<br><br>"
                 "<code class='block-code'>field            writable by  storage   read by\n"
                 "display_name     rider        stored    the app\n"
                 "phone            rider        stored    the app, re-verified by OTP\n"
                 "trips_this_month internal     derived   recomputed on read from the trips table\n"
                 "lifetime_value   internal     derived   recomputed on read from the ledger\n"
                 "rate_plan        internal     stored    the fare service, on every trip\n"
                 "legacy_vip       internal     stored    nothing \u2014 retired in March\n"
                 "payout_account   internal     stored    the payouts worker</code><br>"
                 "The app only ever sends the two rider-writable fields. The mobile client was "
                 "captured sending this, and the response came back with all seven fields in it:<br><br>"
                 "<code class='block-code'>PATCH /v2/riders/2210\n"
                 "{\"display_name\": \"T. Okafor\"}</code><br>"
                 "Discounted fares are decided by one field on this record. Name the single field a "
                 "rider could add to that body to change what they are charged \u2014 it has to be "
                 "internal rather than rider-writable, stored rather than derived (a derived field is "
                 "recomputed on the next read, so setting it achieves nothing), and actually read by "
                 "something that matters.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{field_name}</code>",
        "flag": "FLAG{rate_plan}",
        "points": 125,
        "notes": [
            ("It is a binding bug, not an authorization bug", "Which is exactly why authorization review misses it. The caller is authenticated, they are editing their own record, and the route's permission check passes honestly. The flaw is that the model's write surface is wider than the form's, and the request body &mdash; not the server &mdash; decides which part of it gets used."),
            ("Three questions on every field", "Who may write it, where it is stored, and who reads it. A derived field is harmless to set because the next read overwrites it. A stored field nobody reads is harmless too, until a service starts reading it again. A stored field a billing, entitlement or permission check consults is the whole finding, and the retired field sitting next to it is the distractor."),
            ("How to fix it properly", "Bind an explicit allowlist of writable fields, per role, per endpoint &mdash; Rails <code>strong_parameters</code>, Django serialiser <code>fields</code>, Pydantic models with the internal fields simply absent from the request schema. Better still, keep entitlement state out of the object the user is permitted to edit at all; a rider record and a billing record do not need to be the same row."),
            ("Key tools", "An intercepting proxy to add fields to a captured request &nbsp;&middot;&nbsp; the API's own responses, which usually enumerate the model for you &mdash; the same over-wide serialiser that leaks fields also documents what to try writing &nbsp;&middot;&nbsp; <code>arjun</code> for discovering parameters a handler accepts but does not advertise &nbsp;&middot;&nbsp; for defence, schema validation with <code>additionalProperties: false</code>"),
        ],
    },
    {
        "id": 85, "title": "85 \u00b7 More Than the Screen Shows",
        "category": "Data Exposure", "module": "api",
        "skill": "Finding sensitive fields a client filters but the API returns",
        "story": "The screen is not the API. When a mobile app shows four fields, that is the app "
                 "choosing four fields out of whatever the server sent &mdash; and anybody can read "
                 "the response the app filtered, because it arrived in their own browser or on their "
                 "own phone. Filtering in the client is presentation, not security.<br><br>"
                 "The rider profile screen displays a name, a phone number, a rating and a trip count. "
                 "Here is what <code>GET /v2/riders/8812</code> actually returns to it:<br><br>"
                 "<code class='block-code'>{\n"
                 "  \"id\": 8812,\n"
                 "  \"display_name\": \"A. Boateng\",\n"
                 "  \"phone\": \"+1-555-0142\",\n"
                 "  \"rating\": 4.87,\n"
                 "  \"trips_this_month\": 23,\n"
                 "  \"email\": \"a.boateng@contoso.com\",\n"
                 "  \"date_of_birth\": \"1991-04-18\",\n"
                 "  \"rate_plan\": \"retail\",\n"
                 "  \"payout_account\": \"pa-5531\",\n"
                 "  \"support_pin\": \"8260\",\n"
                 "  \"fraud_score\": 0.12,\n"
                 "  \"internal_notes\": \"escalated once, resolved\",\n"
                 "  \"last_known_lat\": 39.9526,\n"
                 "  \"last_known_lon\": -75.1652\n"
                 "}</code><br>"
                 "Ten fields never reach the screen. One of them is the value the support desk asks a "
                 "caller to read out to prove who they are \u2014 which this endpoint hands to anyone "
                 "who can call it. Report that value.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{pin_nnnn}</code>",
        "flag": "FLAG{pin_8260}",
        "points": 125,
        "notes": [
            ("One serialiser, every audience", "The usual cause is a single model serialiser reused by the mobile app, the admin console and the partner integration, because writing three was more work. Whoever added <code>support_pin</code> for the support tool added it for all three. The response is correct for the widest caller and wrong for every other one."),
            ("Why it is worse than it looks", "A leaked identity-verification value is a social-engineering kit: the attacker now passes the support desk's own check and can move the phone number, which moves the OTP, which moves the account. Location, date of birth and a fraud score in the same payload make it a profile rather than a leak. And none of it appears in any screenshot, so nobody reviewing the app sees a problem."),
            ("Where to look for it", "Open the network tab, or point a proxy at the app, and read what came back rather than what was drawn. Then compare the field list against what the screen uses. The same habit finds the mass-assignment surface from the previous topic: an over-wide response is usually an over-wide write path too."),
            ("Key tools", "Browser devtools Network tab, or <code>mitmproxy</code> / <code>Burp</code> for a phone &nbsp;&middot;&nbsp; <code>jq 'keys'</code> to list the fields a response actually carries &nbsp;&middot;&nbsp; for defence, per-audience response schemas, <code>@expose</code>-style allowlists, and a CI check that fails when a response contains a field no client reads"),
        ],
    },
    {
        "id": 86, "title": "86 \u00b7 Counting the Tries",
        "category": "Rate Limiting", "module": "api",
        "skill": "Reading a distributed brute force past a per-address rate limit",
        "story": "A rate limit is only a limit on the dimension it counts. This one-time-code endpoint "
                 "allows five attempts per source address per sixty seconds, enforced at the gateway. "
                 "There is no per-account counter and no lockout, codes are four digits, and a failed "
                 "attempt does not invalidate the code.<br><br>"
                 "<code class='block-code'>01:47:06  203.0.113.14   acct-0994  code=2201  401 bad_code\n"
                 "01:47:17  203.0.113.19   acct-0731  code=5107  401 bad_code\n"
                 "01:47:22  198.51.100.31  acct-0318  code=4419  200 verified\n"
                 "01:47:28  203.0.113.23   acct-0994  code=2664  401 bad_code\n"
                 "01:47:39  203.0.113.31   acct-0731  code=5936  401 bad_code\n"
                 "01:47:50  203.0.113.38   acct-0994  code=3127  401 bad_code\n"
                 "01:48:01  203.0.113.44   acct-0731  code=6765  401 bad_code\n"
                 "01:48:09  198.51.100.76  acct-0552  code=7731  401 bad_code\n"
                 "01:48:12  203.0.113.52   acct-0994  code=3590  401 bad_code\n"
                 "01:48:23  203.0.113.61   acct-0731  code=7594  401 bad_code\n"
                 "01:48:34  203.0.113.14   acct-0994  code=4053  401 bad_code\n"
                 "01:48:35  198.51.100.76  acct-0552  code=7713  200 verified\n"
                 "01:48:45  203.0.113.19   acct-0731  code=8423  401 bad_code\n"
                 "01:48:56  203.0.113.23   acct-0994  code=4516  401 bad_code\n"
                 "01:49:07  203.0.113.31   acct-0731  code=9252  401 bad_code\n"
                 "01:49:18  203.0.113.38   acct-0994  code=4979  401 bad_code\n"
                 "01:49:29  203.0.113.44   acct-0731  code=0081  401 bad_code\n"
                 "01:49:40  203.0.113.52   acct-0994  code=5442  401 bad_code\n"
                 "01:49:51  203.0.113.61   acct-0731  code=0910  401 bad_code\n"
                 "01:50:02  203.0.113.14   acct-0994  code=5905  401 bad_code\n"
                 "01:50:13  203.0.113.19   acct-0731  code=6042  200 verified\n"
                 "01:50:24  203.0.113.23   acct-0994  code=6368  401 bad_code\n"
                 "01:50:35  203.0.113.31   acct-0994  code=6831  401 bad_code</code><br>"
                 "Not one address broke the rule it was given. Two accounts were attacked anyway: name "
                 "the one that was brute-forced to a successful verification, and the number of verify "
                 "attempts the log records against it, the success included. The account that took the "
                 "most attempts is not the one that fell.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{acct-nnnn_n}</code>",
        "flag": "FLAG{acct-0731_9}",
        "points": 150,
        "notes": [
            ("Counting the wrong thing", "Per-address throttling assumes addresses are scarce. They cost a few cents an hour from any cloud or residential proxy pool, so the limit becomes a per-attacker cost rather than a control. What protects an account is a counter on the account: attempts per identity per window, a lockout or exponential backoff, and codes long enough and short-lived enough that counting matters."),
            ("Reading the pattern", "The signature is one target seen from many sources, each individually well behaved. So pivot the log the other way round: group by account rather than by address, and count attempts and distinct addresses per account. Legitimate users verify in one or two tries from one address; a brute force shows dozens of tries from a rotating pool. Then check which of those targets ever returned a success."),
            ("Volume is not the finding", "The loudest target here never got in, and the quieter one did, because a four-digit code is luck as much as volume. Ranking by attempt count and reporting the top row would have named the wrong account &mdash; a detection has to combine the volume signal with the outcome, not stop at the volume."),
            ("Key tools", "<code>awk '{print $3}' log | sort | uniq -c | sort -rn</code> gives attempts per account in one line &nbsp;&middot;&nbsp; <code>grep verified</code> gives the outcomes &nbsp;&middot;&nbsp; in a SIEM, the rule is a per-account aggregation over a sliding window with a distinct-source count &nbsp;&middot;&nbsp; for defence, per-account counters, device binding, and alerting on one account seen from many addresses"),
        ],
    },
    {
        "id": 87, "title": "87 \u00b7 Signed, Not Sealed",
        "category": "API Authentication", "module": "api",
        "skill": "Finding what a request signature does not cover",
        "story": "Partner integrations often sign requests instead of carrying a bearer token: an HMAC "
                 "over some canonical form of the request, with a shared secret. A signature authorises "
                 "exactly what it covers, and not one byte more, so the first thing to read is the "
                 "definition of the canonical string.<br><br>"
                 "<code class='block-code'>x-sig = HMAC-SHA256(secret, canonical), hex, lowercase\n"
                 "canonical = METHOD + \"\\n\" + path + \"\\n\" + x-ts\n"
                 "\n"
                 "The gateway recomputes x-sig and rejects any request where it\n"
                 "does not match. It does not record which timestamps it has seen.</code><br>"
                 "Four captured requests from partner <code>ptr-04</code>. Every one of these "
                 "signatures verifies correctly against the shared secret:<br><br>"
                 "<code class='block-code'>req-2205  received 08:02:11\n"
                 "  POST /v2/payouts   x-ts 1766559731\n"
                 "  x-sig be826b8492f6d31095964cf66ee119b61a07052fc1470433410b974e8c1a6405\n"
                 "  {\"account\":\"acct-0094\",\"amount_cents\":1250000}\n"
                 "\n"
                 "req-2206  received 08:19:40\n"
                 "  GET /v2/payouts    x-ts 1766560780\n"
                 "  x-sig 25665044a78f55b935a449a24fd752efbdf8a584a917b2b3883793915d4c07de\n"
                 "  (no body)\n"
                 "\n"
                 "req-2207  received 08:33:02\n"
                 "  POST /v2/parcels/bulk   x-ts 1766561582\n"
                 "  x-sig 23aa14d677fdaa034afcf3790cc266ad14faf65ef6bae5a184f85b4c376b11d4\n"
                 "  {\"manifest\":\"mf-2219\",\"count\":84}\n"
                 "\n"
                 "req-2208  received 08:47:26\n"
                 "  POST /v2/payouts   x-ts 1766559731\n"
                 "  x-sig be826b8492f6d31095964cf66ee119b61a07052fc1470433410b974e8c1a6405\n"
                 "  {\"account\":\"acct-7731\",\"amount_cents\":1250000}</code><br>"
                 "The partner sent three of these. Name the one they did not.<br><br>"
                 "<b>Flag format:</b> <code>FLAG{req-nnnn}</code>",
        "flag": "FLAG{req-2208}",
        "points": 150,
        "notes": [
            ("Sign what you mean to authorise", "This canonical string covers the method, the path and a timestamp. It does not cover the body, so the signature says \u201csomebody holding the secret sent a POST to /v2/payouts at this second\u201d and says nothing at all about who gets paid. Capture one signed request and you hold a reusable authorisation for any payout body you like. The fix is to put a digest of the body in the canonical string &mdash; which is exactly what AWS SigV4\u2019s <code>x-amz-content-sha256</code> and Stripe\u2019s webhook scheme do."),
            ("A timestamp is not a nonce", "The header is there to let the server reject stale requests, but it only does that if the server enforces a window on it, and it only prevents replay if the server also remembers which timestamps or nonces it has already accepted. Here it does neither, so the same timestamp arriving thirty-eight minutes later with a different body is accepted as readily as the original."),
            ("Verify, then compare", "Both halves of this matter. Recomputing the HMAC proves the capture is genuine and your understanding of the canonical form is right &mdash; <code>printf 'POST\\n/v2/payouts\\n1766559731' | openssl dgst -sha256 -hmac \"$SECRET\"</code>. Comparing the signatures across captures is what exposes the design flaw: two requests that differ in body and arrival time cannot legitimately carry the same signature."),
            ("Key tools", "<code>openssl dgst -sha256 -hmac</code> or Python\u2019s <code>hmac</code> module to reproduce a signature &nbsp;&middot;&nbsp; an intercepting proxy to replay a captured one with a changed body &nbsp;&middot;&nbsp; for defence, sign a body digest, enforce a tight clock-skew window, reject replayed nonces, and use <code>hmac.compare_digest</code> rather than <code>==</code> so verification is constant time"),
        ],
    },
]


# ── Modules / tracks ──────────────────────────────────────────────────────────
# The ladder outgrew a single grid at ~20 cards, so challenges are grouped into
# tracks. `module` on each challenge is the slug; anything without one falls back
# to "foundations" (the original 20).
MODULES = [
    {
        "slug": "foundations", "name": "CTF Foundations", "icon": "🎓", "section": "Fundamentals",
        "level": "Start here", "kind": "ctf",
        "blurb": "Encoding, recon, file analysis, crypto, web, auth and injection. "
                 "Builds the vocabulary every other track assumes.",
    },
    {
        "slug": "network", "name": "Network Traffic Analysis", "icon": "🌐", "section": "Blue Team",
        "level": "Core skill",
        "blurb": "Read real packet captures in Wireshark: harvest cleartext credentials, "
                 "reassemble TCP streams, decode DNS exfiltration, read a port scan.",
    },
    {
        "slug": "logs", "name": "Log Analysis & Detection", "icon": "📊", "section": "Blue Team",
        "level": "Defensive",
        "blurb": "The blue-team track. Find the one success in a brute force, the 200 among "
                 "the 404s, impossible travel, and evidence an attacker tried to destroy.",
    },
    {
        "slug": "phishing", "name": "Phishing & Email Forensics", "icon": "📧", "section": "Blue Team",
        "level": "Defensive",
        "blurb": "Triage real .eml files: trace Received hops to the true origin, read "
                 "SPF/DKIM/DMARC, unmask deceptive links, decode attachments safely.",
    },
    {
        "slug": "networking", "name": "Networking 101", "icon": "🔌", "section": "Networking",
        "level": "Start here",
        "blurb": "The vocabulary the other tracks assume: subnets and broadcast, "
                 "CIDR host math, public vs private addresses, well-known ports, "
                 "routing tables and how a name becomes an IP.",
    },
    {
        "slug": "troubleshooting", "name": "Troubleshooting 101", "icon": "🔧", "section": "Networking",
        "level": "Core skill",
        "blurb": "Diagnose a broken network from real command output: dead links, "
                 "DNS vs connectivity, wrong masks, missing default routes, IP "
                 "conflicts and traffic silently dropped at a firewall.",
    },
    {
        "slug": "protocols", "name": "Protocols & Ports", "icon": "📡", "section": "Networking",
        "level": "Core skill",
        "blurb": "What actually moves the data: the OSI layers, the TCP three-way "
                 "handshake, TCP vs UDP vs ICMP, the DHCP (DORA) lease, and naming a "
                 "protocol from its well-known port. All data is inline — no downloads.",
    },
    {
        "slug": "routing", "name": "Routing & Delivery", "icon": "🧭", "section": "Networking",
        "level": "Core skill",
        "blurb": "How a packet picks its path: static vs learned routes, longest-prefix "
                 "match, breaking a tie by metric, and reading hop count from a packet's "
                 "TTL. Picks up where the default gateway leaves off. Data inline.",
    },
    {
        "slug": "linux", "name": "Linux Essentials", "icon": "🐧", "section": "Fundamentals",
        "level": "Core skill",
        "blurb": "Live on the command line: rwx permissions and the SUID bit, reading "
                 "ps/top for a runaway process, counting with grep, pulling a field with "
                 "awk, and mapping a listening port to its PID with ss. Data inline.",
    },
    {
        "slug": "windows", "name": "Windows & Active Directory", "icon": "🪟", "section": "Fundamentals",
        "level": "Core skill",
        "blurb": "The Windows side: Security event IDs and logon types in Event Viewer, "
                 "Run-key persistence in the Registry, a Group Policy password setting, "
                 "and privileged-group membership in Active Directory. Data inline.",
    },
    {
        "slug": "security", "name": "Security Fundamentals", "icon": "🔐", "section": "Fundamentals",
        "level": "Start here",
        "blurb": "The concepts the whole field rests on: the CIA triad, authentication "
                 "vs authorization, symmetric vs asymmetric crypto, the TLS handshake, "
                 "hashing (and why it isn't encryption), and IDS vs IPS. Data inline.",
    },
    {
        "slug": "ot", "name": "OT / ICS Fundamentals", "icon": "🏭", "section": "Blue Team",
        "level": "Specialist",
        "blurb": "Industrial control systems: read Modbus, watch an unauthenticated write "
                 "open a breaker, pull credentials off Telnet, and apply the SRP triad.",
    },
    {
        "slug": "api", "name": "API Security", "icon": "\U0001f517", "section": "Fundamentals",
        "level": "Core skill",
        "blurb": "Where most of the attack surface actually is: object-level authorization, "
                 "routes the spec never mentioned, mass assignment, responses that say more "
                 "than the screen shows, rate limits counting the wrong thing, and what a "
                 "request signature does not cover. Data inline.",
    },
    {
        "slug": "stego", "name": "Steganography & Hidden Data", "icon": "\U0001f9e9", "section": "Fundamentals",
        "level": "Core skill",
        "blurb": "Finding what a file is not showing you: zero-width characters, letter "
                 "case, acrostics, image and audio LSB, and data appended past the end marker.",
    },
]
MODULE_BY_SLUG = {m["slug"]: m for m in MODULES}

# Two kinds of track. "ctf" keeps the capture-the-flag format: a hidden flag you
# go and find, scored in points. Everything else is a *study guide* — the same
# material, read as a reference chapter, with an ungraded self-check at the end
# instead of a scored flag. The CTF track is surfaced on /theme-ctfs alongside
# the standalone theme CTFs; the home page is the study-guide library.
CTF_MODULES = [m for m in MODULES if m.get("kind") == "ctf"]
GUIDE_MODULES = [m for m in MODULES if m.get("kind") != "ctf"]
CTF_SLUGS = {m["slug"] for m in CTF_MODULES}
GUIDE_SLUGS = {m["slug"] for m in GUIDE_MODULES}


def is_guide(challenge):
    """True for a study-guide topic, False for a scored CTF challenge."""
    return challenge["module"] in GUIDE_SLUGS
SECTION_ORDER = ["Fundamentals", "Networking", "Blue Team"]
DEFAULT_MODULE = "foundations"

# Documents served by the /docs tab (also used for per-challenge further reading).
APP_DIR = os.path.dirname(os.path.abspath(__file__))
DOCS_DIR = os.path.join(APP_DIR, "docs")
# Challenge artifacts (captures, logs, .eml files) generated at build time.
FILES_DIR = os.path.join(APP_DIR, "challenge_files")
# Links tab — a curated list of external resources shown on the /links tab.
# Each entry: `title`, `url`, optional `description`, optional `category` (groups the
# link under a heading; uncategorised links fall under DEFAULT_LINK_CATEGORY). Add a
# link by appending a dict here — no template or route change.
LINKS = [
    # Seeded 2026-12-14 from the BSides Philly 2026 talks (Carlo Anez Mazurco's
    # "Learn how to run a CTF", and Breach Craft's "Red Teaming in the AI Era").
    # Every URL below was looked up and confirmed, not guessed.

    # ── Practice & training ───────────────────────────────────────────────────
    # Places to go and actually do it. First in LINK_CATEGORY_ORDER because for a
    # club member this is the most immediately useful thing on the page.
    {"category": "Practice & training", "title": "picoCTF",
     "url": "https://picoctf.org/",
     "description": "Beginner-friendly CTF challenges from Carnegie Mellon. The closest "
                    "thing to this site's study guides with a scoreboard attached \u2014 "
                    "the natural next step after CTF Foundations."},
    {"category": "Practice & training", "title": "PortSwigger Web Security Academy",
     "url": "https://portswigger.net/web-security",
     "description": "Free web security labs from the people who make Burp Suite. The "
                    "best free coverage of the web half of the field."},
    {"category": "Practice & training", "title": "pwn.college",
     "url": "https://pwn.college/",
     "description": "Binary exploitation and low-level security courses. Goes far "
                    "deeper than anything here does on memory and the stack."},
    {"category": "Practice & training", "title": "CryptoHack",
     "url": "https://cryptohack.org/",
     "description": "Cryptography challenges, worked by hand. Picks up where the "
                    "encoding and hashing topics stop."},
    {"category": "Practice & training", "title": "CyberDefenders",
     "url": "https://cyberdefenders.org/",
     "description": "Blue team, DFIR and threat-hunting labs. Grouped here rather than "
                    "under blue team because it is somewhere to practise, not a tool."},
    {"category": "Practice & training", "title": "VulnHub",
     "url": "https://www.vulnhub.com/",
     "description": "Downloadable vulnerable VMs to attack on your own machine. Pairs "
                    "with the Ludus and Proxmox entries below \u2014 drop one in a range."},

    # ── Build a lab ───────────────────────────────────────────────────────────
    {"category": "Build a lab", "title": "Ludus",
     "url": "https://docs.ludus.cloud/",
     "description": "Define a whole multi-VM range \u2014 domain controller, "
                    "workstations, SIEM, attacker box \u2014 in one YAML file and deploy "
                    "it on Proxmox. A fresh range takes 30\u201360 minutes and snapshots "
                    "make it disposable. Source: github.com/badsectorlabs/ludus "
                    "(the older cisagov repo is archived)."},
    {"category": "Build a lab", "title": "Proxmox VE",
     "url": "https://www.proxmox.com/en/products/proxmox-virtual-environment/overview",
     "description": "The hypervisor underneath Ludus \u2014 VMs, VLANs and snapshots. "
                    "Snapshots are what make a range disposable."},
    {"category": "Build a lab", "title": "Ansible",
     "url": "https://docs.ansible.com/",
     "description": "Agentless config management. Ludus drives it under the hood, and "
                    "it is the obvious way to hand an AI agent a bounded set of "
                    "repeatable actions."},
    {"category": "Build a lab", "title": "minikube",
     "url": "https://minikube.sigs.k8s.io/docs/",
     "description": "Single-node Kubernetes for a consistent local cluster \u2014 the "
                    "base of the sandbox stack from the run-a-CTF talk."},
    {"category": "Build a lab", "title": "Cilium",
     "url": "https://cilium.io/",
     "description": "eBPF networking with default-deny policy between pods. The piece "
                    "that stops one player's container reaching another's."},
    {"category": "Build a lab", "title": "Tetragon",
     "url": "https://tetragon.io/",
     "description": "eBPF runtime telemetry: see process execution, file access and "
                    "network activity inside containers. The 'what actually happened' "
                    "half of a sandbox."},
    {"category": "Build a lab", "title": "Kyverno",
     "url": "https://kyverno.io/",
     "description": "Kubernetes policy and resource guardrails \u2014 stops a challenge "
                    "container eating the cluster."},
    {"category": "Build a lab", "title": "GitHub Container Registry (GHCR)",
     "url": "https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry",
     "description": "Pin and reuse challenge images so an event can run offline and "
                    "reproduce exactly."},

    # ── Blue team & hunting ───────────────────────────────────────────────────
    {"category": "Blue team & hunting", "title": "Elastic Security",
     "url": "https://www.elastic.co/security",
     "description": "Open-source SIEM. Run it locally on a range and it sees "
                    "everything \u2014 the easiest detection stack to stand up, and the "
                    "best place to learn what attack telemetry actually looks like "
                    "before you meet a tuned commercial one."},
    {"category": "Blue team & hunting", "title": "Sysmon",
     "url": "https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon",
     "description": "Deep Windows process, network and file telemetry \u2014 process "
                    "creation, network connections, image loads. The standard thing to "
                    "install on a Windows lab VM alongside Defender when you want to see "
                    "what an attack leaves behind."},
    {"category": "Blue team & hunting", "title": "NOVA \u2014 prompt pattern matching",
     "url": "https://github.com/Nova-Hunting/nova-framework",
     "description": "Open-source \u2018YARA for prompts\u2019: keyword, semantic and "
                    "LLM-based rules for detecting malicious or injected prompts. Worth "
                    "a look if you want to see how detection engineering is adapting to "
                    "AI systems."},
    {"category": "Blue team & hunting", "title": "Impacket",
     "url": "https://github.com/fortra/impacket",
     "description": "Python classes for Windows network protocols \u2014 smbexec, "
                    "secretsdump and friends. The toolkit underneath a great deal of "
                    "Active Directory attack tooling; pairs with the Windows & AD "
                    "study guide."},

    # ── CTF & community ───────────────────────────────────────────────────────
    {"category": "CTF & community", "title": "Blue Team Village",
     "url": "https://blueteamvillage.org/",
     "description": "Runs Project Obsidian and the DEF CON blue-team CTF. The source of "
                    "the challenge-design rules this platform now follows."},
    {"category": "CTF & community", "title": "OWASP CTF in a Box",
     "url": "https://ctf.owasp.org/",
     "description": "Self-hosted platform for running a security-learning CTF event. "
                    "The follow-up from the OWASP conversation."},

    # ── News & reading ────────────────────────────────────────────────────────
    {"category": "News & reading", "title": "SANS Internet Storm Center",
     "url": "https://isc.sans.edu/",
     "description": "Daily threat diary and security reports. Short, practical, and "
                    "written by working analysts \u2014 a good habit to build."},
    {"category": "News & reading", "title": "Hacker News",
     "url": "https://news.ycombinator.com/",
     "description": "Tech and security news. Read the comments as well as the links; "
                    "that is usually where the detail is."},
]

# Category display order on the Links page. Categories not listed here follow in
# first-appearance order. Links with no `category` go under DEFAULT_LINK_CATEGORY.
DEFAULT_LINK_CATEGORY = "Resources"
LINK_CATEGORY_ORDER = ["Practice & training", "Build a lab", "Blue team & hunting",
                       "CTF & community", "News & reading"]


def grouped_links():
    """[(category, [link, ...]), ...] — LINK_CATEGORY_ORDER first, then first-seen order."""
    order = []
    groups = {}
    for link in LINKS:
        cat = link.get("category") or DEFAULT_LINK_CATEGORY
        if cat not in groups:
            groups[cat] = []
            order.append(cat)
        groups[cat].append(link)
    ordered = [c for c in LINK_CATEGORY_ORDER if c in groups]
    ordered += [c for c in order if c not in LINK_CATEGORY_ORDER]
    return [(c, groups[c]) for c in ordered]

# Theme CTFs — self-contained, story-driven CTF pages served on the Theme CTFs tab.
# Each is one standalone HTML file in THEME_CTFS_DIR, served at /theme-ctfs/<slug>.
# Flags are checked client-side (SHA-256) inside the page; progress lives in the
# browser only. Organizer answer keys are kept OUT of the repo. Add a CTF by
# dropping its HTML in theme_ctfs/ and appending a dict here.
THEME_CTFS_DIR = os.path.join(APP_DIR, "theme_ctfs")
THEME_CTFS = [
    {
        # Not a standalone file: the CTF Foundations track is server-rendered and
        # includes two deliberately vulnerable routes (18/19) that need real
        # endpoints, so it is linked in place rather than exported to one page.
        "slug": "foundations",
        "title": "CTF Foundations",
        "tagline": "Twenty challenges. The vocabulary every other track assumes.",
        "blurb": "The capture-the-flag track, moved here from the home page &mdash; "
                 "encoding, recon, file analysis, crypto, web, auth and real "
                 "injection. Flags are hidden in artifacts and endpoints and you "
                 "go and find them, scored in points. "
                 "<b>FLAG{...}</b> flags, 2,575 points, progress saved in your session.",
        "url": "/module/foundations",
        "same_tab": True,
    },
    {
        # Seasonal: sits here through December so it is the first thing players meet
        # after Foundations. Move it below brass-mask in January.
        "slug": "krampus-protocol",
        "title": "Krampus Protocol",
        "tagline": "Nine stations. Eleven weeks inside. The list was never the target.",
        "blurb": "An OT/ICS incident on the busiest night of the year &mdash; the workshop "
                 "is a plant with kilns, pressure vessels, light curtains and a sleigh bay, "
                 "and somebody has been switching its protections off one at a time. Modbus "
                 "registers, alarm suppression, Safety/Reliability/Performance triage, "
                 "historian replay, firmware hash verification, control-logic review, "
                 "Purdue-level egress and checksum tampering, against a 2.5-hour clock. "
                 "<b>COAL{...}</b> flags, 1,850 points, progress saved in your browser.",
        "file": "krampus-protocol.html",
    },
    {
        # Sequel to krampus-protocol and seasonal with it: move both below brass-mask
        # in January. Same adversary, the other side of the desk.
        "slug": "krampus-bounty",
        "title": "Krampus Bounty",
        "tagline": "Nine tickets. Forty-one reports. The queue is the attack surface.",
        "blurb": "A bug bounty triage queue on Christmas Eve &mdash; you are the triager, not "
                 "the hunter, and the report that matters is one the policy tells you to "
                 "close. Scope reading, duplicate root-cause triage, CVSS v3.1 scoring, "
                 "spotting a fabricated proof-of-concept, IDOR from access logs, JWT "
                 "verification against a leaked key, chaining two closed Lows into a "
                 "critical, and verifying a revocation list. "
                 "<b>BOUNTY{...}</b> flags, 1,900 points, progress saved in your browser.",
        "file": "krampus-bounty.html",
    },
    {
        "slug": "undocumented",
        "title": "Undocumented",
        "tagline": "Nine endpoints. One weekend. The spec is not the API.",
        "blurb": "An authorised pre-launch test of a courier platform&rsquo;s API &mdash; the "
                 "mobile app, the partner integration and the warehouse console are all the "
                 "same gateway, and nobody has compared the published specification to the "
                 "live route table in eleven months. Shadow endpoints, object-level "
                 "authorisation, HMAC request signing and replay, a verb the policy forgot, "
                 "mass assignment, per-address rate limits, an unprotected GraphQL mutation "
                 "and a reflected CORS origin, against a 2.5-hour change freeze. "
                 "<b>API{...}</b> flags, 1,900 points, progress saved in your browser.",
        "file": "undocumented.html",
    },
    {
        "slug": "alpha-fox-zero",
        "title": "Protocol: Alpha Fox Zero",
        "tagline": "Nine rooms. One guest. Get off the grid.",
        "blurb": "A spy-thriller escape room in nine challenges &mdash; crypto, "
                 "network forensics, OSINT, steganography, cracking, OPSEC and "
                 "signals &mdash; across the burned safe house CINDERBLOCK. "
                 "<b>AFZ{...}</b> flags, 1,650 points, progress saved in your browser.",
        "file": "alpha-fox-zero.html",
    },
    {
        "slug": "night-ledger",
        "title": "Night Ledger",
        "tagline": "Nine boxes. Ninety minutes. Lock the vault back down.",
        "blurb": "An incident-response night at a private bank &mdash; a wall of "
                 "safe-deposit boxes, each a breached system you secure in turn: "
                 "log triage, a leaked portal, hashes, steganography, reversing, "
                 "exfil forensics and OPSEC, against a 90-minute clock. "
                 "<b>NL{...}</b> flags, 1,750 points, progress saved in your browser.",
        "file": "night-ledger.html",
    },
    {
        "slug": "carrier-wave",
        "title": "Protocol: Carrier Wave",
        "tagline": "Nine SIM cards. One tone at midnight. Take them off the air.",
        "blurb": "A doomsday-signal thriller in nine sites &mdash; a free SIM card in every "
                 "pocket and a tone that switches off restraint. Hex and Base32, DNS "
                 "tunnelling, Vigen&egrave;re, password cracking, zero-width stego, XOR "
                 "reversing and impossible-travel analysis, against a 2-hour clock. "
                 "<b>CW{...}</b> flags, 1,800 points, progress saved in your browser.",
        "file": "carrier-wave.html",
    },
    {
        "slug": "brass-mask",
        "title": "Brass Mask",
        "tagline": "Nine panels. Six names. One of them is his.",
        "blurb": "A crate-digging mystery told in comic panels &mdash; an estate sale "
                 "turns up the records, invoices and lost four-track tape of a masked MC "
                 "who answered to six names and signed none. Base64, anagrams, "
                 "capitalisation stego, base36, WAV audio forensics, tempo-and-key "
                 "correlation, barcode check digits and stylometry. "
                 "<b>DOOM{...}</b> flags, 1,900 points, progress saved in your browser.",
        "file": "brass-mask.html",
    },
]
THEME_CTFS_BY_SLUG = {t["slug"]: t for t in THEME_CTFS}

# ── Progressive hints ─────────────────────────────────────────────────────────
# Three tiers per challenge, each revealed only on click. The old always-visible
# "Hint:" line gave away the exact command before a student had tried anything;
# retrieval effort is where the learning happens, so the command is now the LAST
# resort rather than the first thing on the page.
#
# Tiers 1-2 are authored here. Tier 3 is lifted automatically from the inline
# "<b>Hint:</b>" that used to sit in the story, so no existing guidance is lost.
HINT_TIERS = {
    1: [("Nudge", "The string ends in <code>=</code>. That padding character is the signature of one specific encoding — which one?"),
        ("Method", "It's Base64. Every language and CyberChef can decode it, and on the command line the tool is named after it.")],
    2: [("Nudge", "Those pairs only ever use the digits 0-9 and the letters a-f. What numbering system has exactly 16 digits?"),
        ("Method", "Hexadecimal. Each pair of characters is one byte, and each byte is one ASCII character.")],
    3: [("Nudge", "Eight digits per group, nothing but 1s and 0s. Each group is a single character."),
        ("Method", "Each 8-bit group is an ASCII code point. Convert binary to decimal, then decimal to a character.")],
    4: [("Nudge", "The page shows you what it wants you to see. The file the browser built it from can hold more."),
        ("Method", "View the page source. Browsers parse comments but never display them, which makes them a classic hiding place.")],
    5: [("Nudge", "A response is more than its body. Every page arrives with a set of metadata you never see."),
        ("Method", "Read the HTTP response headers rather than the page content — DevTools' Network tab, or a request that prints headers only.")],
    6: [("Nudge", "Binary files still contain readable text. You just can't see it by opening them in a text editor."),
        ("Method", "There is a standard tool that extracts printable character sequences from any file. Pipe its output to a search.")],
    7: [("Nudge", "A file's extension is just part of its name. Nothing forces it to be honest."),
        ("Method", "Identify the file by its contents instead of its name, then open it with whatever program actually matches.")],
    8: [("Nudge", "Word lengths and the <code>FLAG{}</code> shape are intact — only the letters themselves changed. So each letter maps to exactly one other letter."),
        ("Method", "A fixed-shift substitution cipher. ROT13 rotates every letter 13 places through the alphabet.")],
    9: [("Nudge", "Same cipher as the last challenge, but the shift isn't 13. How many shifts are even possible?"),
        ("Method", "Only 25 useful shifts exist, so try all of them and read which output is English. That is brute force.")],
    10: [("Nudge", "The server asked your browser to remember something about who you are. You can read what it remembered."),
         ("Method", "DevTools &rarr; Application &rarr; Cookies. If the server trusts a cookie's value, editing that value changes what the server believes about you.")],
    11: [("Nudge", "Everything after the <code>?</code> in the address bar was sent by you, not decided by the server."),
         ("Method", "Edit the query string directly in the address bar and reload the page.")],
    12: [("Nudge", "Websites publish a file that tells search engine crawlers which paths to stay away from. That list is public."),
         ("Method", "Request <code>/robots.txt</code>. Anything marked Disallow is a path someone wanted kept out of search results.")],
    13: [("Nudge", "Not every page on a site is linked from somewhere. Common directory names are common for a reason."),
         ("Method", "Guess predictable paths by hand — the kind of name a developer would pick for old files they meant to delete.")],
    14: [("Nudge", "An image carries more than its pixels. Cameras and editing tools write information into the file itself."),
         ("Method", "Read the image's embedded metadata rather than viewing the picture.")],
    15: [("Nudge", "Every file format begins with a fixed signature. The extension claimed PDF — check what the first bytes actually say."),
         ("Method", "Dump the opening bytes in hex and compare them against known file signatures.")],
    16: [("Nudge", "Shipped hardware and software arrive with a password already set. Most people never change it."),
         ("Method", "Try the well-known default username and password pairs against the admin account.")],
    17: [("Nudge", "Your token isn't random — look closely at it. Does it decode into something meaningful?"),
         ("Method", "It's encoded, not encrypted. Decode it, change who it claims you are, then re-encode it the same way.")],
    18: [("Nudge", "This tool runs a real system command with your input placed inside it. What if your input ended that command early and started another?"),
         ("Method", "Shell metacharacters chain a second command onto the first. The flag sits in a file at the root of the filesystem.")],
    19: [("Nudge", "Your username is pasted straight into a database query. What if it contained query syntax instead of a name?"),
         ("Method", "Break out of the string literal, then either make the condition always true or comment out the password check entirely.")],
    20: [("Nudge", "Nothing in this one is new. It is three things you have already done, performed in sequence."),
         ("Method", "Start with recon to find a hidden path, decode what you find there, then pass the result along as a URL parameter.")],
}

# One line shown the moment a challenge is solved — the peak-attention moment,
# which previously displayed only a point total.
TAKEAWAYS = {
    1: "Base64 is encoding, not encryption. It hides nothing from anyone who recognizes it — treat it as plain text.",
    2: "Hex is how analysts read raw bytes. You will see it in packet captures, file headers and memory dumps for the rest of your career.",
    3: "Binary, hex and text are three views of the same bytes. Being able to move between them is a core analyst skill.",
    4: "Anything delivered to the browser is public. Comments, hidden fields and commented-out code all ship to the attacker.",
    5: "Headers carry authentication, caching and security policy. Reading them is the first step of almost every web assessment.",
    6: "Before anything clever, run strings. It is the single highest-yield first move on an unknown file.",
    7: "Never trust an extension. Malware delivery relies on people trusting the name instead of the contents.",
    8: "ROT13 is obfuscation, not cryptography. Preserved word shapes are the tell that a substitution cipher is in play.",
    9: "A tiny key space means no security. If the possibilities can be enumerated, they will be.",
    10: "Never trust client-side values. Anything the browser holds, the user can edit — the server must re-verify.",
    11: "User-supplied parameters are attacker-controlled input. Authorization has to be checked server-side, every request.",
    12: "robots.txt is a recon goldmine. It is a list of paths someone specifically wanted hidden.",
    13: "Unlinked does not mean inaccessible. Attackers enumerate paths with wordlists; obscurity is not access control.",
    14: "Metadata leaks more than people expect — GPS coordinates, usernames, software versions, internal paths.",
    15: "File signatures beat file names. This is how forensic tools identify evidence regardless of what it is called.",
    16: "Default credentials remain one of the most common real-world breaches. Changing them is the cheapest security win there is.",
    17: "Encoding is not authentication. Session tokens must be random and server-validated, never a decodable username.",
    18: "Unsanitized input reaching a shell is remote code execution. Never build shell commands from user input.",
    19: "Parameterized queries stop this cold. String-concatenated SQL is still breaching real companies today.",
    20: "Real intrusions are chains. Each step is individually small; the impact comes from linking them together.",
}

# Further reading per challenge, pointing at the PDFs already in docs/.
# Filenames are resolved against DOCS_DIR at import, so a renamed or removed PDF
# silently drops out of the UI instead of rendering a dead link.
DOC_LINKS = {
    1: ["What_is_a_CTF.pdf", "Beginner's Guide to Cyber & CTFs.pdf"],
    2: ["Beginner's Guide to Cyber & CTFs.pdf"],
    3: ["Beginner's Guide to Cyber & CTFs.pdf"],
    4: ["Beginner's Guide to Cyber & CTFs.pdf"],
    5: ["Beginner's Guide to Cyber & CTFs.pdf"],
    6: ["CTF_VM_Setup_Guide.pdf", "Beginner's Guide to Cyber & CTFs.pdf"],
    7: ["CTF_VM_Setup_Guide.pdf"],
    8: ["Beginner's Guide to Cyber & CTFs.pdf"],
    9: ["Beginner's Guide to Cyber & CTFs.pdf"],
    10: ["Think_Like_a_Hacker_CTF.pdf"],
    11: ["Think_Like_a_Hacker_CTF.pdf"],
    12: ["Think_Like_a_Hacker_CTF.pdf"],
    13: ["Think_Like_a_Hacker_CTF.pdf", "CTF_VM_Setup_Guide.pdf"],
    14: ["CTF_VM_Setup_Guide.pdf"],
    15: ["CTF_VM_Setup_Guide.pdf"],
    16: ["Think_Like_a_Hacker_CTF.pdf"],
    17: ["Think_Like_a_Hacker_CTF.pdf"],
    18: ["Think_Like_a_Hacker_CTF.pdf"],
    19: ["Think_Like_a_Hacker_CTF.pdf"],
    20: ["Think_Like_a_Hacker_CTF.pdf", "What_is_a_CTF.pdf"],
}

HINT_TIERS.update({
    21: [("Nudge", "Two TCP conversations are in this capture. One is just a page load; the other submits a form. Which HTTP method sends form data in the body?"),
         ("Method", "Filter for POST requests, then follow that HTTP stream and read the request body. The form fields are plain <code>name=value</code> pairs."),
         ("Exact command", "<code>tshark -r portal_capture.pcap -Y 'http.request.method==\"POST\"' -T fields -e urlencoded-form.value</code> &nbsp;or in Wireshark: filter <code>http.request.method == \"POST\"</code> then right-click &rarr; Follow &rarr; HTTP Stream")],
    22: [("Nudge", "Searching individual packets will fail here — that's the lesson. TCP is a byte stream, so where does the complete message exist?"),
         ("Method", "Let TCP reassemble the conversation: follow the stream and read the server's side of it in order."),
         ("Exact command", "In Wireshark: right-click any packet &rarr; <b>Follow &gt; TCP Stream</b>. On the command line: <code>tshark -r relay_session.pcap -qz follow,tcp,ascii,0</code>")],
    23: [("Nudge", "Most lookups are ordinary plant hostnames. A handful go to a domain that isn't — and their leftmost labels are long and hex-looking."),
         ("Method", "Extract every query name, keep the ones for the odd domain, take the first label of each in sequence order, concatenate them and decode from hex."),
         ("Exact command", "<code>tshark -r dns_traffic.pcap -Y 'dns.qry.name contains \"tunnel\"' -T fields -e dns.qry.name | cut -d. -f1 | tr -d '\\n' | xxd -r -p</code>")],
    24: [("Nudge", "In a SYN scan, a closed port answers RST/ACK and an open one answers SYN/ACK. Which port answered differently?"),
         ("Method", "Filter for packets with both SYN and ACK set to find the single open port, then follow the later conversation to that port and read the banner the service sent."),
         ("Exact command", "<code>tshark -r scan_capture.pcap -Y 'tcp.flags.syn==1 &amp;&amp; tcp.flags.ack==1' -T fields -e tcp.srcport</code> &nbsp;then follow the stream on that port (it's 8291)")],
    25: [("Nudge", "Hundreds of lines say <code>Failed password</code>. The incident is the line that doesn't."),
         ("Method", "Find the attacking IP from the failures, then search for <code>Accepted</code> from that same IP. The marker is logged on the next lines of that session."),
         ("Exact command", "<code>grep 'Accepted' auth.log</code> &nbsp;— then look at the lines immediately after the one from <code>203.0.113.47</code>")],
    26: [("Nudge", "The scanner's requests almost all returned 404. You want the one that didn't."),
         ("Method", "The status code is the 9th whitespace-separated field in the combined log format, so filter on it directly."),
         ("Exact command", "<code>awk '$9==200' access.log | grep 203.0.113.47</code>")],
    27: [("Nudge", "Group the log by user and look at where each one connected from. One account appears in two very different places."),
         ("Method", "List unique user + geo pairs to find the account with two locations, then read that account's consecutive session lines and the note on the anomalous one."),
         ("Exact command", "<code>awk -F, '{print $2, $4}' vpn_sessions.log | sort -u</code> &nbsp;then <code>grep m.okafor vpn_sessions.log</code>")],
    28: [("Nudge", "The live log is missing the hours you care about — and it says so. Where else does log data live on a Linux host?"),
         ("Method", "Logs rotate: yesterday's entries moved to a <code>.1</code> file before the clear. Search the rotated copy."),
         ("Exact command", "<code>grep -i marker plant_syslog.log.1</code> &nbsp;or just <code>cat plant_syslog.log.1</code>")],
    29: [("Nudge", "Each mail server adds its own <code>Received:</code> line to the top. So which end of the stack is the oldest hop?"),
         ("Method", "Read the Received headers from the bottom up. The earliest one is the originating relay — and it added an extra header of its own."),
         ("Exact command", "<code>grep -iA3 '^received' phish_01.eml | tail -12</code> &nbsp;— look at the bottom-most Received block")],
    30: [("Nudge", "The receiving mail server already did the work of checking whether the sender claim was genuine. It wrote the result down."),
         ("Method", "Read the <code>Authentication-Results</code> header. All three of SPF, DKIM and DMARC failed, and an audit note sits in the same header."),
         ("Exact command", "<code>grep -iA5 'authentication-results' phish_02.eml</code>")],
    31: [("Nudge", "The email shows you a real Microsoft URL. That's the decoy — look at where each link actually points, not what it displays."),
         ("Method", "Pull every <code>href</code> out of the raw HTML. One of them doesn't match its own anchor text at all."),
         ("Exact command", "<code>grep -o 'href=\"[^\"]*\"' phish_03.eml</code>")],
    32: [("Nudge", "The attachment is base64 text sitting in the message source. You never need to run it to read it."),
         ("Method", "Parse the MIME parts and decode the base64 body of the attachment, or copy the base64 block out and decode it by hand."),
         ("Exact command", "<code>python3 -I -c \"import email;m=email.message_from_file(open('phish_04.eml'));[print(p.get_payload(decode=True).decode()) for p in m.walk() if p.get_filename()]\"</code>")],
})

TAKEAWAYS.update({
    21: "If it isn't encrypted, assume it's already been read. Internal networks are not private.",
    22: "Packets aren't messages. Reassemble the stream before you conclude something isn't there.",
    23: "DNS is a covert channel. If you only inspect HTTP, you are not inspecting egress.",
    24: "A scan tells an attacker what exists; a banner tells them what to exploit. Don't advertise versions.",
    25: "Failed logins are noise. One success after many failures is an incident — alert on the transition.",
    26: "In a scan log the path is what was tried; the status code is what exists. Read the codes.",
    27: "One identity cannot be in two places at once. Geo-velocity catches credential theft with no malware signature.",
    28: "A cleared log is evidence, not an absence of it. Ship logs off-host so the local copy stops being authoritative.",
    29: "From: is free text. Received headers added by your own infrastructure are the part you can trust.",
    30: "DMARC failure on a message claiming a real organisation is close to conclusive. Alignment is what matters.",
    31: "Link text and link destination are unrelated. Check the registrable domain, not the display text.",
    32: "Attachments are text in the message source — decode statically, never double-click. Double extensions hide intent.",
})

DOC_LINKS.update({
    21: ["Getting_Started_with_Wireshark.pdf", "CTF_VM_Setup_Guide.pdf"],
    22: ["Getting_Started_with_Wireshark.pdf"],
    23: ["Getting_Started_with_Wireshark.pdf", "Think_Like_a_Hacker_CTF.pdf"],
    24: ["Getting_Started_with_Wireshark.pdf", "Think_Like_a_Hacker_CTF.pdf"],
    25: ["Think_Like_a_Hacker_CTF.pdf"],
    26: ["Think_Like_a_Hacker_CTF.pdf"],
    27: ["Think_Like_a_Hacker_CTF.pdf"],
    28: ["Think_Like_a_Hacker_CTF.pdf"],
    29: ["Analysts_Guide_to_Phishing_Emails.pdf"],
    30: ["Analysts_Guide_to_Phishing_Emails.pdf"],
    31: ["Analysts_Guide_to_Phishing_Emails.pdf"],
    32: ["Analysts_Guide_to_Phishing_Emails.pdf"],
})

HINT_TIERS.update({
    33: [("Nudge", "A /24 fixes the first three octets. The broadcast is the top of the range — what's the largest value a single octet can hold?"),
         ("Method", "Keep 10.0.5 and set the last octet to its maximum. Network is .0, broadcast is .255."),
         ("Exact command", "<code>ipcalc 10.0.5.37/24</code> &nbsp;or&nbsp; <code>python3 -c \"import ipaddress;print(ipaddress.ip_interface('10.0.5.37/24').network.broadcast_address)\"</code>")],
    34: [("Nudge", "32 total bits minus the prefix gives the host bits. Two addresses in every subnet can't be assigned."),
         ("Method", "Usable = 2^(32 − prefix) − 2. For /27 that's 2^5 − 2."),
         ("Exact command", "<code>ipcalc 192.168.40.0/27</code> &nbsp;or&nbsp; <code>python3 -c \"import ipaddress;print(ipaddress.ip_network('192.168.40.0/27').num_addresses-2)\"</code>")],
    35: [("Nudge", "Four of the five sit inside a reserved private or link-local block. Learn the blocks and the odd one out is obvious."),
         ("Method", "Rule out 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 and 169.254.0.0/16. The address left over is public."),
         ("Exact command", "<code>for ip in 10.4.2.9 172.16.30.1 192.168.100.5 203.0.113.10 169.254.8.8; do python3 -c \"import ipaddress,sys;print(sys.argv[1], ipaddress.ip_address(sys.argv[1]).is_private)\" $ip; done</code>")],
    36: [("Nudge", "Three ports belong on a web server. The fourth is remote desktop. Which port is RDP's well-known port?"),
         ("Method", "Map each port to its service: 22 SSH, 80/443 HTTP(S), 3389 RDP. The odd one out is RDP on 3389."),
         ("Exact command", "<code>grep -E '3389|3306|rdp' /etc/services</code> &nbsp;·&nbsp; or just recall the top-20 well-known ports")],
    37: [("Nudge", "Which line matches a destination that fits none of the specific routes?"),
         ("Method", "Read the line beginning <code>default via</code>; the IP after <code>via</code> is the gateway."),
         ("Exact command", "<code>ip route | awk '/^default/{print $3}'</code>")],
    38: [("Nudge", "Is there a line for hmi.plant.local in /etc/hosts? If not, which answer did the system use?"),
         ("Method", "No hosts entry means the lookup went to DNS; read the address dig returned."),
         ("Exact command", "<code>getent hosts hmi.plant.local</code> &nbsp;or&nbsp; <code>dig +short hmi.plant.local</code>")],
    39: [("Nudge", "The interface is admin-UP, but look at the first flag and the state field."),
         ("Method", "NO-CARRIER + state DOWN = no signal on the wire. That's Layer 1 — a cable/port/link problem."),
         ("Exact command", "<code>ip link show eth0</code> &nbsp;then&nbsp; <code>ethtool eth0 | grep -i 'link detected'</code>")],
    40: [("Nudge", "One command uses a number, the other a name. Which one fails, and what has to happen before a name-ping sends a packet?"),
         ("Method", "Ping-by-IP works but ping-by-name fails before sending → name resolution (DNS) is broken, not connectivity."),
         ("Exact command", "<code>ping -c1 8.8.8.8</code> vs <code>ping -c1 google.com</code> &nbsp;then&nbsp; <code>dig @8.8.8.8 google.com</code>")],
    41: [("Nudge", "Compare the host's prefix length to the /24 the rest of the LAN uses. Which is bigger, and what does that make the host think is 'local'?"),
         ("Method", "The host is /16 on a /24 LAN, so it ARPs for addresses it should route via the gateway. The mask is wrong."),
         ("Exact command", "<code>ip addr show eth0 | grep inet</code> &nbsp;— compare the /NN to the gateway's subnet")],
    42: [("Nudge", "Compare this routing table to a healthy one. What line is normally first and is absent here?"),
         ("Method", "There is no <code>default via</code> line, so off-subnet traffic has no route. The default route is missing."),
         ("Exact command", "<code>ip route | grep '^default' || echo 'no default route'</code>")],
    43: [("Nudge", "The log names one IP but two different hardware addresses. What does it mean for one address to have two MACs?"),
         ("Method", "Two MACs claiming one IP is an address conflict; ARP flaps between them, causing the intermittent drops."),
         ("Exact command", "<code>arping -D -I eth0 192.168.1.80</code> &nbsp;·&nbsp; <code>ip neigh | grep 192.168.1.80</code>")],
    44: [("Nudge", "Hop 1 answers; everything after is stars. What kind of device accepts your gateway's traffic then silently discards the rest?"),
         ("Method", "All-stars immediately past your own gateway, with no ICMP reject, is a firewall dropping the traffic silently."),
         ("Exact command", "<code>traceroute -T -p 443 203.0.113.10</code> &nbsp;— if TCP passes where ICMP dies, it's filtering, not an outage")],
})

HINT_TIERS.update({
    45: [("Nudge", "A switch doesn't understand IP addresses — it only knows hardware (MAC) addresses. Which layer owns MACs and frames?"),
         ("Method", "Find the row whose description is 'a switch forwards a frame by MAC'. Read its layer number and name, lowercase, joined with underscores."),
         ("Exact command", "It's the <code>L2 Data Link</code> row — number 2, name 'Data Link'. Assemble per the format.")],
    46: [("Nudge", "Read the <code>Info</code> column. Packet 2 has two flags set at once — combine those into one word."),
         ("Method", "Packet 1 is a single flag, packet 2 is its two flags written as one word, packet 3 is a single flag. Lowercase each and join the three with underscores."),
         ("Exact command", "Packet 1 = <code>syn</code>, packet 2 = the two combined = <code>synack</code>, packet 3 = <code>ack</code>. Assemble per the format.")],
    47: [("Nudge", "ping and traceroute connect to no port — that rules out the two port-using protocols. Which one has no ports?"),
         ("Method", "Match the 'no ports, ping/traceroute' behaviour (C) to a protocol name, then read that name's number from the IP-protocol-numbers line."),
         ("Exact command", "C with no ports is <code>ICMP</code>, and the table lists ICMP = <code>1</code>. Assemble per the format.")],
    48: [("Nudge", "The address is only final once the server says ACK — not at the Offer. Which line is the ACK?"),
         ("Method", "Read the <code>DHCPACK</code> line; the address after <code>on</code> is the confirmed lease. Write it with underscores instead of dots."),
         ("Exact command", "The <code>DHCPACK on 10.0.0.50</code> line confirms the lease — format that address as the flag.")],
    49: [("Nudge", "Mail transferred <i>between servers</i> has one classic port, and it's one of the four shown. It isn't the web ports."),
         ("Method", "Rule out FTP (21), SSH (22) and HTTPS (443). The remaining port is the server-to-server mail port; name its protocol and the port."),
         ("Exact command", "Port <code>25</code> is SMTP — server-to-server mail transfer. Format per the flag.")],
    50: [("Nudge", "The <code>Codes:</code> legend at the top says what each starting letter means. Which letter is 'static'?"),
         ("Method", "Find the line whose code is <code>S</code>, read its destination network (the part before the <code>/</code>), and write it with underscores."),
         ("Exact command", "The <code>S 10.2.0.0/24</code> line is the static route — destination network 10.2.0.0. Format per the flag.")],
    51: [("Nudge", "First cross off any route that doesn't actually contain <code>10.5.3.9</code> — check the second octet. Then, among what's left, the bigger prefix number wins."),
         ("Method", "10.5.3.9 is inside 0.0.0.0/0, 10.0.0.0/8 and 10.5.0.0/16, but not 10.9.0.0/16. The longest prefix of those three is /16."),
         ("Exact command", "<code>ip route get 10.5.3.9</code> would return the <code>10.5.0.0/16</code> route — network 10.5.0.0, prefix 16. Format per the flag.")],
    52: [("Nudge", "The administrative distance (first bracket number) is the same for both — both are OSPF. So compare the second number, and lower wins."),
         ("Method", "The two metrics are 30 and 10. Lower is preferred, so the installed route's metric is the smaller value."),
         ("Exact command", "<code>[110/10]</code> beats <code>[110/30]</code> — the installed metric is 10. Format per the flag.")],
    53: [("Nudge", "Each hop subtracts exactly one from the TTL. You know the start (64) and the arrival (57)."),
         ("Method", "Hops = starting default − received TTL = 64 − 57."),
         ("Exact command", "64 − 57 = 7. The flag is the hop count in the form <code>FLAG{NN_hops}</code>.")],
})

HINT_TIERS.update({
    54: [("Nudge", "Each group of three is one digit: read=4, write=2, execute=1, added up. Do owner, then group, then other."),
         ("Method", "Skip the leading type char. <code>rwx</code>=4+2+1=7, <code>r-x</code>=4+0+1=5, <code>---</code>=0. Three digits in that order."),
         ("Exact command", "<code>stat -c '%a' deploy.sh</code> would print it. <code>rwxr-x---</code> = 7,5,0 → mode 750.")],
    55: [("Nudge", "Normal execute shows as <code>x</code>. Look for the one owner-execute slot that shows a letter instead."),
         ("Method", "Scan the owner triad of each line for an <code>s</code> where <code>x</code> would be. That file is SUID; take its name."),
         ("Exact command", "<code>find /usr/bin -perm -4000</code> would list it — here it's the <code>-rwsr-xr-x</code> line, <code>passwd</code>.")],
    56: [("Nudge", "The list is already sorted by %CPU, descending. Look at the top rows and the %CPU column."),
         ("Method", "Find the row near 100% CPU and read its PID (the second column)."),
         ("Exact command", "<code>ps aux --sort=-%cpu | head</code> — the 98.7% row is PID 2291.")],
    57: [("Nudge", "Match the last field, the login shell, and pin it to the end of the line so a home dir doesn't false-match."),
         ("Method", "Count the lines whose shell is exactly <code>/bin/bash</code>. Anchor with <code>$</code>."),
         ("Exact command", "<code>grep -c '/bin/bash$' /etc/passwd</code> → 5 (root, j.okafor, m.reyes, backup, l.novak).")],
    58: [("Nudge", "The fields are colon-separated. You want the third one on the <code>m.reyes</code> line — mind the empty comment field."),
         ("Method", "Split on <code>:</code>, select the row for m.reyes, print field 3."),
         ("Exact command", "<code>awk -F: '$1==\"m.reyes\"{print $3}' /etc/passwd</code> → 1012 (not the GID 1003).")],
    59: [("Nudge", "Find the row whose Local Address:Port is <code>0.0.0.0:8080</code>, then read the <code>pid=</code> inside its Process column."),
         ("Method", "The process field is <code>users:((\"name\",pid=N,fd=..))</code>. Take N from the 8080 row."),
         ("Exact command", "<code>ss -tlnp 'sport = :8080'</code> — the python3 listener on 0.0.0.0:8080 is pid 1180.")],
    60: [("Nudge", "The entry labels itself — look at the Event ID field, and note 'Audit Failure' means a failed logon."),
         ("Method", "Read the Event ID value directly; a failed logon is its own fixed ID."),
         ("Exact command", "The <code>Event ID: 4625</code> line — failed logon. (4624 is success.)")],
    61: [("Nudge", "A 4624 carries a Logon Type that says how they got in. RDP has a specific number."),
         ("Method", "Read the <code>Logon Type</code> field on the event. Remote Desktop = type 10."),
         ("Exact command", "The <code>Logon Type: 10</code> line — remote interactive (RDP).")],
    62: [("Nudge", "Three entries point at normal install paths; one points into AppData with a system-sounding, slightly-off name."),
         ("Method", "Find the value whose target is a user-writable AppData path and a lookalike binary, then take its value name (left column)."),
         ("Exact command", "<code>svch0st.exe</code> in <code>AppData\\Roaming</code> is the odd one — its value name is <code>SysUpdate</code>.")],
    63: [("Nudge", "Scan the password-policy lines for the one about length, and read its number."),
         ("Method", "Find 'Minimum password length' and take the character count."),
         ("Exact command", "<code>net accounts</code> would show it — the policy sets 14 characters.")],
    64: [("Nudge", "Two members are expected (the built-in Administrator and a named <code>-adm</code> account). The third doesn't belong."),
         ("Method", "Pick the member that is a service account (<code>svc-*</code>), then write its name with the hyphen as an underscore."),
         ("Exact command", "<code>Get-ADGroupMember \"Domain Admins\"</code> — the outlier is <code>svc-backup</code> → <code>svc_backup</code>.")],
    65: [("Nudge", "Nothing was read and nothing went offline — the data was changed. Which property is about data being accurate and unaltered?"),
         ("Method", "Tampering with data (not stealing, not denying access) attacks integrity."),
         ("Exact command", "Altered balances = an integrity attack → <code>FLAG{cia_integrity}</code>.")],
    66: [("Nudge", "The login succeeded, so proving identity worked. The block happened when checking whether the role was allowed."),
         ("Method", "A 403 after a successful login is an authorization failure, not an authentication one."),
         ("Exact command", "Logged in but refused at /admin → authorization failed → <code>FLAG{failed_authorization}</code>.")],
    67: [("Nudge", "Encrypting with someone's public key, opened only by their private key, needs two different keys. Which family is that?"),
         ("Method", "A public/private key pair is the asymmetric family; RSA is listed there."),
         ("Exact command", "RSA uses a key pair → asymmetric → <code>FLAG{rsa_is_asymmetric}</code>.")],
    68: [("Nudge", "Which single message carries something signed by a CA that proves the server is who it claims to be?"),
         ("Method", "Identity is proven by the server's certificate (step 3), not the Hellos or key exchange."),
         ("Exact command", "The <code>Certificate</code> message proves identity → <code>FLAG{server_certificate}</code>.")],
    69: [("Nudge", "Count the hex characters in the digest, then match the length to the table."),
         ("Method", "The digest is 64 hex characters. The table maps 64 hex to SHA-256."),
         ("Exact command", "<code>echo -n &lt;hash&gt; | wc -c</code> → 64 → SHA-256 → <code>FLAG{sha256_64_hex}</code>.")],
    70: [("Nudge", "There's no key and no way back to the input — you can only hash a guess and compare. What's that property called?"),
         ("Method", "A process that goes forward only and can't be reversed is 'one-way'. Join the two words with a hyphen."),
         ("Exact command", "Hashing is one-way (no key, no inverse) → <code>FLAG{hash_is_one-way}</code>.")],
    71: [("Nudge", "The appliance sat in the traffic path and dropped the packet before it arrived. Only one of the two can do that."),
         ("Method", "An out-of-band IDS can only alert; an inline device that drops packets is an IPS."),
         ("Exact command", "Inline + dropped the packet = IPS → <code>FLAG{inline_block_ips}</code>.")],
})

TAKEAWAYS.update({
    33: "Network is the floor of the range, broadcast is the ceiling. Everything between is yours to assign.",
    34: "Always subtract two. The network and broadcast addresses are real and can't be hosts.",
    35: "If it isn't in 10/8, 172.16/12, 192.168/16 or 169.254/16, it's public — and public traffic is egress.",
    36: "A service is only as safe as its bind address. 0.0.0.0 on a remote-admin port is an open door.",
    37: "The default route is the exit door. Find it before you blame anything past the subnet.",
    38: "Resolution is files-then-DNS. Know which answered and you know where to fix a wrong address.",
    39: "NO-CARRIER means stop and check the cable. Nothing above Layer 1 works until Layer 1 does.",
    40: "Ping an IP, then a name. That one test splits 'DNS' from 'down' in five seconds.",
    41: "A mismatched mask breaks 'who is local'. Partial, inconsistent reachability means check the prefix.",
    42: "LAN works but the internet doesn't, and DNS is fine? Look for the missing default route first.",
    43: "One IP, two MACs, intermittent drops. Address conflicts flap — reserve statics in DHCP.",
    44: "Stars right after your gateway mean something is dropping you silently. Test the port, not just ICMP.",
})

TAKEAWAYS.update({
    45: "Switch = Layer 2 (MAC/frames), router = Layer 3 (IP/packets). Name the layer and you know which tool to reach for.",
    46: "SYN → SYN-ACK → ACK, every time. No handshake, no TCP data — and a half-finished one is how scans and SYN floods work.",
    47: "TCP reliable (6), UDP fast (17), ICMP is control-not-cargo (1) with no ports. The protocol decides what evidence even exists.",
    48: "No address is really yours until the DHCP ACK. DORA = Discover, Offer, Request, Ack — and a rogue step can hijack your network.",
    49: "The port names the protocol. 25 = SMTP server-to-server mail, and like FTP/Telnet/HTTP it's cleartext by default — assume it's readable.",
    50: "The code letter says how a route was learned. S is hand-typed; O/R are learned. That tells you where — and whether — to make a change.",
    51: "Routers pick the most specific route, not the first. Longest prefix wins, and /0 (the default) only wins when nothing else matches.",
    52: "Equal routes? Lowest metric wins — but only after administrative distance (trust in the source) is compared first.",
    53: "Routers decrement TTL by one per hop. Start default minus arrival TTL = hops — the same trick traceroute runs on purpose.",
})

TAKEAWAYS.update({
    54: "r=4, w=2, x=1, three groups, three digits. Reading a mode at a glance is a core Linux literacy.",
    55: "An s where x should be means SUID — the program runs as its owner. SUID-root is the first stop in Linux privesc.",
    56: "ps/top sort by CPU; the PID is your handle. Identify via /proc/<pid>/exe before you kill it.",
    57: "grep -c counts matching lines — anchor the pattern ($) so you count the field you mean, not a stray substring.",
    58: "awk -F splits on a delimiter and prints the field you want. UID 0 is root whatever the name says.",
    59: "ss -tlnp maps a listening port to its owning PID. A public listener (0.0.0.0) owned by an odd process is a lead.",
    60: "4625 = failed logon, 4624 = success. Many 4625s then a 4624 for one account is a successful brute force.",
    61: "A 4624's Logon Type says how: 3 network, 10 RDP. A service account with a type-10 logon is stolen-credential behaviour.",
    62: "Run keys launch at logon — the #1 persistence spot. A system-sounding binary in AppData is the tell.",
    63: "gpresult shows the policy actually enforced. Confirm what's set, not what someone thinks is set.",
    64: "Domain Admins should be a tiny, named list. A service account in it is near-total compromise — enumerate it first.",
    65: "Steal = confidentiality, tamper = integrity, take down = availability. Name the property to frame the risk.",
    66: "AuthN proves who; AuthZ decides what you may do. 401 = log in, 403 = logged in but not allowed. Most access bugs are AuthZ.",
    67: "Symmetric = one shared key (fast, bulk); asymmetric = a key pair (exchange + signatures). Real systems use both.",
    68: "The TLS certificate is what proves the server's identity — signed by a CA your client trusts. Don't click past a bad one.",
    69: "Count the hex: 32 MD5, 40 SHA-1, 64 SHA-256. And MD5/SHA-1 are broken — don't trust them for security.",
    70: "Hashing is one-way: no key, no reverse. You don't decrypt a hash, you guess against it — so salt and use a slow algorithm.",
    71: "IDS watches a copy and alerts; IPS sits inline and can drop. Detection is the same — placement decides whether you can stop it.",
})


# ── OT / ICS (72-75), restored from c23bfad ─────────────────────────────────
HINT_TIERS.update({
    72: [("Nudge", "Wireshark dissects port 502 as Modbus/TCP for you. Most packets are the same read loop — find the one exchange that isn't."),
         ("Method", "Filter on Modbus and compare function codes. The repeated ones are <code>0x03</code> (Read Holding Registers); the odd one out is a device-identification request whose reply carries a string."),
         ("Exact command", "<code>tshark -r modbus_poll.pcap -qz follow,tcp,ascii,0 | tail -5</code> &nbsp;or filter <code>modbus</code> in Wireshark and read the last response")],
    73: [("Nudge", "Function code <code>0x05</code> is Write Single Coil. Who sent one, and is that address supposed to be talking to a PLC at all?"),
         ("Method", "Isolate the coil write in the capture to confirm the command and its source, then line its timestamp up against the alarm journal and read the acknowledgement token."),
         ("Exact command", "<code>tshark -r modbus_write.pcap -Y 'modbus.func_code==5' -T fields -e ip.src -e modbus.reference_num</code> &nbsp;then <code>grep ack_token breaker_alarm.log</code>")],
    74: [("Nudge", "Telnet sends one keystroke per packet, so the password is never in any single packet. Same technique as challenge 22."),
         ("Method", "Follow the TCP stream to reassemble the whole session. You'll see the login, the password typed character by character, and the key the gateway issued on success."),
         ("Exact command", "<code>tshark -r plc_telnet.pcap -qz follow,tcp,ascii,0</code> &nbsp;— look for <code>session-key:</code>")],
    75: [("Nudge", "This one is about judgement, not tooling. Read the file's own comments — it tells you how to rank the three vertices."),
         ("Method", "Find the <code>[review]</code> section. It spells out the precedence order and stores it in a setting."),
         ("Exact command", "<code>grep srp_precedence hmi_station.conf</code>")],
})

TAKEAWAYS.update({
    72: "Modbus has no authentication by design. You cannot patch that, so the network has to provide it.",
    73: "Reachability is the vulnerability. If a host can reach port 502, it can operate the plant.",
    74: "Legacy cleartext protocols hand over credentials to anyone on the path. Front them with a bastion or remove them.",
    75: "In OT the order is Safety, then Reliability, then Performance. Anyone inverting it is making a decision that isn't theirs.",
})

DOC_LINKS.update({
    72: ["OT_101_From_IT_to_OT.pdf", "OT_ICS_Hacking_Protocols_and_Tools.pdf", "Getting_Started_with_Wireshark.pdf"],
    73: ["OT_101_From_IT_to_OT.pdf", "OT_ICS_Hacking_Protocols_and_Tools.pdf"],
    74: ["OT_ICS_Hacking_Protocols_and_Tools.pdf", "Getting_Started_with_Wireshark.pdf"],
    75: ["OT_101_From_IT_to_OT.pdf", "OT_ICS_Hacking_Protocols_and_Tools.pdf"],
})

# ── Steganography & Hidden Data (76-81) ─────────────────────────────────────
HINT_TIERS.update({
    76: [("Nudge", "The visible sentence is the cover, not the message. Count the characters in that line and compare with what you can see &mdash; the difference is the payload."),
         ("Method", "Print the code point of every character. Two of them are invisible and alternate: <code>U+200B</code> and <code>U+200C</code>. Map one to 0 and the other to 1, group into eight, and decode as ASCII until the null byte."),
         ("Exact command", "<code>python3 -I -c \"t=open('note.txt',encoding='utf-8').read();b=''.join('1' if c=='\\u200c' else '0' for c in t if c in '\\u200b\\u200c');print(''.join(chr(int(b[i:i+8],2)) for i in range(0,len(b)-7,8)))\"</code> &nbsp;&mdash; paste the line into <code>note.txt</code> first")],
    77: [("Nudge", "Nothing is wrong with the words. Read the shape of the text instead: which letters are capitals, and in what order?"),
         ("Method", "Walk the string, keep only alphabetic characters, and emit 1 for uppercase and 0 for lowercase. Eight bits is one character; stop when you hit the null byte."),
         ("Exact command", "<code>python3 -I -c \"t=open('sheet.txt').read();b=''.join('1' if c.isupper() else '0' for c in t if c.isalpha());print(''.join(chr(int(b[i:i+8],2)) for i in range(0,len(b)-7,8)))\"</code>")],
    78: [("Nudge", "He signed it where nobody reads. The lines are deliberately seven, and the first character of each is doing the work."),
         ("Method", "Take the first letter of every line, top to bottom, and read them as one word. Lowercase it for the flag."),
         ("Exact command", "<code>cut -c1 sleeve_notes.txt | tr -d '\\n' | tr 'A-Z' 'a-z'</code>")],
    79: [("Nudge", "Nothing in the picture changed by more than one unit, so do not look at the picture. Look at the bottom bit of each red value."),
         ("Method", "Decompress the IDAT data, strip the per-row filter byte (it is 0 on every row), then walk the RGB triples in order taking <code>red &amp; 1</code>. Group into eight and decode until the null byte."),
         ("Exact command", "<code>zsteg -E b1,r,lsb,xy corridor_still.png</code> &nbsp;&middot;&nbsp; dependency-free: <code>python3 -I -c \"import zlib,struct;d=open('corridor_still.png','rb').read();i=d.index(b'IDAT');raw=zlib.decompress(d[i+8:d.index(b'IEND')-4]);w=24;px=[raw[y*(w*3+1)+1+x*3] for y in range(12) for x in range(w)];b=''.join(str(v&1) for v in px);print(''.join(chr(int(b[j:j+8],2)) for j in range(0,len(b)-7,8)).split(chr(0))[0])\"</code>")],
    80: [("Nudge", "The hiss is the point. A 16-bit sample changed by one is inaudible &mdash; so read the bottom bit of every sample rather than listening."),
         ("Method", "Open the file with Python's <code>wave</code> module, read all frames, unpack them as signed 16-bit little-endian, and take <code>sample &amp; 1</code> in order. Eight bits per character, stop at the null byte."),
         ("Exact command", "<code>python3 -I -c \"import wave,struct;w=wave.open('four_track.wav','rb');f=w.readframes(w.getnframes());s=struct.unpack('&lt;%dh'%(len(f)//2),f);b=''.join(str(v&amp;1) for v in s);print(''.join(chr(int(b[i:i+8],2)) for i in range(0,len(b)-7,8)).split(chr(0))[0])\"</code>")],
    81: [("Nudge", "The image is genuine and complete. Ask instead where the PNG officially ends, and whether the file stops there too."),
         ("Method", "Find the <code>IEND</code> chunk &mdash; the last four bytes after it are its CRC, and anything beyond that is appended data no decoder reads. Print it as text."),
         ("Exact command", "<code>strings sleeve_scan.png | tail -2</code> &nbsp;&middot;&nbsp; or <code>binwalk sleeve_scan.png</code> to see it reported as trailing data")],
})

TAKEAWAYS.update({
    76: "Any channel with two distinguishable states can carry data. Invisible code points survive copy-paste, so normalise or strip non-printing characters on input.",
    77: "The payload can be the formatting rather than the text. A document that \u201creads fine\u201d has not been checked for hidden data.",
    78: "A null cipher hides the reading order, not the characters, so there is no anomaly to detect statistically. Suspect the format, not the bytes.",
    79: "Changing a pixel by one is invisible to the eye but not to statistics. Re-encode or strip images leaving a sensitive network rather than hoping to detect every payload.",
    80: "Audio carries roughly a kilobyte per second of payload in its bottom bits, inaudibly. Lossy conversion destroys it \u2014 which is both the limitation and the control.",
    81: "A decoder stopping at the end marker does not mean the file stops there. Appended data is trivially found and trivially stripped, so check for it and re-encode on upload.",
})

DOC_LINKS.update({
    76: ["Think_Like_a_Hacker_CTF.pdf"],
    81: ["Think_Like_a_Hacker_CTF.pdf"],
})

HINT_TIERS.update({
    82: [("Nudge", "The status column is not the finding. Read it next to the account named in the response body, and ask which probe returned a record the caller had already been refused."),
         ("Method", "Two probes asked for a receipt. One asked by parcel id, which the handler checks; the other asked by the reference printed on the label, which it does not. Compare each 200 against the token's own account."),
         ("Exact command", "With two accounts and <code>curl</code>: <code>curl -H \"Authorization: Bearer $TOK_A\" .../receipt?ref=$REF_FROM_B</code> &mdash; if that returns B's record, the handler is authorising the reference rather than the caller.")],
    83: [("Nudge", "Diff the two tables on method <i>and</i> path together. Three live routes are not in the specification; the platform probe accounts for one of them."),
         ("Method", "List the (method, path) pairs from the spec, list them from the gateway, and subtract. Ignore <code>/healthz</code>. What is left is a business route nobody wrote down &mdash; report its route id."),
         ("Exact command", "<code>comm -13 &lt;(sort spec.txt) &lt;(sort routes.txt)</code> after cutting both files down to <code>METHOD path</code> columns &nbsp;&middot;&nbsp; in CI, <code>schemathesis run --checks all</code> against the spec reports the same drift")],
    84: [("Nudge", "Three of the seven fields are rider-writable or derived, which rules them out. Of the internal, stored ones, ask which is actually read by something that decides money."),
         ("Method", "Filter the model on three conditions at once: internal rather than rider, stored rather than derived, and read by a live service. Exactly one field satisfies all three; the retired one next to it satisfies only two."),
         ("Exact command", "Test it by adding the field to the captured body: <code>curl -X PATCH -H 'Content-Type: application/json' -d '{\"display_name\":\"T. Okafor\",\"&lt;field&gt;\":\"staff\"}' .../v2/riders/2210</code> &mdash; if the response echoes the new value, the binder has no allowlist.")],
    85: [("Nudge", "Count the fields the screen uses, then count the fields in the response. The gap is the finding; the specific value you want is the one a support agent would ask a caller to read out."),
         ("Method", "Walk the ten fields the app never draws and ask what each one would let someone do. One of them is an identity-verification value, which means whoever reads this response can pass the support desk's own check."),
         ("Exact command", "<code>curl -s .../v2/riders/8812 | jq 'keys'</code> to list what the endpoint really returns, then <code>jq '.support_pin'</code> &nbsp;&middot;&nbsp; on a phone, point <code>mitmproxy</code> at the app and read the response the client filtered")],
    86: [("Nudge", "No single address broke the five-per-minute rule, so stop reading the log by address. Group it by account instead."),
         ("Method", "Count attempts per account and note which accounts ever returned <code>200 verified</code>. Ordinary riders verify in one or two tries. Two accounts took many more &mdash; take the one that both took many and succeeded, then count its lines, the success included."),
         ("Exact command", "<code>awk '{print $3}' otp.log | sort | uniq -c | sort -rn</code> for the counts, then <code>grep -c 'acct-0731' otp.log</code> and <code>grep verified otp.log</code> for the outcome")],
    87: [("Nudge", "Read the canonical string definition and list what it does not include. Then sort the captures by <code>x-ts</code> rather than by the time they arrived."),
         ("Method", "Two requests carry the same timestamp and the same signature, arrived forty-five minutes apart, and do not carry the same body &mdash; which is only possible because the body is outside the signature and the gateway remembers no timestamps. The later arrival is the forgery."),
         ("Exact command", "<code>printf 'POST\\n/v2/payouts\\n1766559731' | openssl dgst -sha256 -hmac \"$SECRET\"</code> reproduces that signature for any body at all, which is the whole point.")],
})

TAKEAWAYS.update({
    82: "Authentication answers who is calling; object-level authorization has to answer, for every record, whether it is theirs. Check it on every identifier a handler accepts, not just the obvious one.",
    83: "You cannot protect a route you do not know about. Build the inventory from the gateway and the code, then treat anything the published spec cannot explain as a finding.",
    84: "Mass assignment is a binding bug, so authorization review will not catch it. Allowlist the writable fields per role, and keep entitlement state out of objects users may edit.",
    85: "Filtering in the client is presentation, not security. Return per-audience responses instead of one wide serialiser shared by the app, the admin console and the partners.",
    86: "A limit on the wrong dimension is not a limit. Count attempts per account as well as per address, and alert on one account seen from many sources.",
    87: "A signature authorises exactly what it covers. Sign a digest of the body, enforce a window on the timestamp, and reject a nonce you have already accepted.",
})

_HINT_MARKER = "<b>Hint:</b>"


def _split_inline_hint(story):
    """Split a story into (body, trailing inline hint) on the legacy marker."""
    if _HINT_MARKER not in story:
        return story, ""
    body, _, hint = story.partition(_HINT_MARKER)
    body = body.rstrip()
    while body.endswith("<br>"):
        body = body[: -len("<br>")].rstrip()
    return body, hint.strip()


def _prepare_challenges():
    """Attach hints, takeaway and further-reading links to each challenge."""
    for c in CHALLENGES:
        body, inline_hint = _split_inline_hint(c["story"])
        c["story"] = body

        tiers = list(HINT_TIERS.get(c["id"], []))
        if inline_hint:
            tiers.append(("Exact command", inline_hint))
        c["hints"] = tiers

        c["takeaway"] = TAKEAWAYS.get(c["id"], "")
        c.setdefault("module", DEFAULT_MODULE)
        c["docs"] = [name for name in DOC_LINKS.get(c["id"], [])
                     if os.path.isfile(os.path.join(DOCS_DIR, name))]


_prepare_challenges()


# ── Anonymous aggregate stats (instructor view) ───────────────────────────────
# Process-local counters only: no identities, nothing written to disk, and the
# whole thing resets when the container restarts — i.e. per club meeting.
# Purpose is to show which challenge is burning the room, nothing about any
# individual student.
_STATS_LOCK = threading.Lock()
CHALLENGE_STATS = {c["id"]: {"attempts": 0, "solves": 0} for c in CHALLENGES}
SESSION_COUNT = {"total": 0}


def record_attempt(cid, correct):
    with _STATS_LOCK:
        row = CHALLENGE_STATS.get(cid)
        if row is None:
            return
        row["attempts"] += 1
        if correct:
            row["solves"] += 1


def record_session():
    with _STATS_LOCK:
        SESSION_COUNT["total"] += 1


def module_challenges(slug):
    return [c for c in CHALLENGES if c["module"] == slug]


def module_progress(modules=None):
    """Per-track progress. Study guides measure topics reviewed; the CTF track
    measures points earned, so each gets the percentage that means something."""
    solved = set(get_solved())
    out = []
    for m in (modules if modules is not None else MODULES):
        chs = module_challenges(m["slug"])
        pts = sum(c["points"] for c in chs)
        got = sum(c["points"] for c in chs if c["id"] in solved)
        done = sum(1 for c in chs if c["id"] in solved)
        guide = m.get("kind") != "ctf"
        pct = (round(done / len(chs) * 100) if chs else 0) if guide \
              else (round(got / pts * 100) if pts else 0)
        out.append({**m, "count": len(chs), "solved": done, "points": pts,
                    "earned": got, "pct": pct, "guide": guide})
    return out


def module_neighbours(c):
    """Previous/next challenge id within the same track (None at the ends)."""
    ids = [x["id"] for x in module_challenges(c["module"])]
    try:
        i = ids.index(c["id"])
    except ValueError:
        return None, None, 0, 0
    prev_id = ids[i - 1] if i > 0 else None
    next_id = ids[i + 1] if i < len(ids) - 1 else None
    return prev_id, next_id, i + 1, len(ids)


def header_ctx(active, show_stats=True):
    """Context every page's shared header needs."""
    solved = get_solved()
    return {
        "active": active,
        "show_stats": show_stats,
        "score": get_score(),
        "total": TOTAL_POINTS,
        "solved_count": sum(1 for c in CTF_CHALLENGES if c["id"] in set(solved)),
        "total_challenges": TOTAL_CHALLENGES,
        "topics_done": topics_reviewed(),
        "total_topics": TOTAL_TOPICS,
    }


def stats_rows():
    """Per-challenge aggregates, hardest-first by failed attempts per solve."""
    rows = []
    with _STATS_LOCK:
        for c in CHALLENGES:
            st = CHALLENGE_STATS[c["id"]]
            attempts, solves = st["attempts"], st["solves"]
            failures = attempts - solves
            # Failed attempts per solve: how much the room struggled to get there.
            friction = (failures / solves) if solves else (float(failures) if failures else 0.0)
            rows.append({
                "id": c["id"], "title": c["title"], "category": c["category"],
                "attempts": attempts, "solves": solves, "failures": failures,
                "friction": round(friction, 1),
                "rate": round(solves / attempts * 100) if attempts else 0,
            })
    rows.sort(key=lambda r: (-r["friction"], -r["failures"], r["id"]))
    return rows




FLAG_MAP = {c["flag"]: c["id"] for c in CHALLENGES}
# Scoring covers the CTF track only. Study-guide topics are reviewed, not scored,
# so they must not inflate the denominator on the header chip or the progress bar.
CTF_CHALLENGES = [c for c in CHALLENGES if c["module"] in CTF_SLUGS]
GUIDE_TOPICS = [c for c in CHALLENGES if c["module"] in GUIDE_SLUGS]
TOTAL_POINTS = sum(c["points"] for c in CTF_CHALLENGES)
TOTAL_CHALLENGES = len(CTF_CHALLENGES)
TOTAL_TOPICS = len(GUIDE_TOPICS)

# First-appearance order of categories, derived so a challenge in a brand-new
# category can never silently render nowhere (it used to be a hardcoded list).
CATEGORY_ORDER = list(dict.fromkeys(c["category"] for c in CHALLENGES))

# ── SQLite for flag 19 ────────────────────────────────────────────────────────
def init_db():
    conn = sqlite3.connect("/tmp/users.db")
    conn.execute("CREATE TABLE IF NOT EXISTS users (username TEXT, password TEXT, flag TEXT)")
    conn.execute("DELETE FROM users")
    conn.execute("INSERT INTO users VALUES ('admin','s3cr3tP@ss!','FLAG{sql_injection_bypasses_auth}')")
    conn.execute("INSERT INTO users VALUES ('guest','guest','no_flag_for_guests')")
    conn.commit()
    conn.close()

init_db()

# ── Helpers ───────────────────────────────────────────────────────────────────
def get_solved():
    return session.get("solved", [])

def mark_solved(flag):
    solved = get_solved()
    cid = FLAG_MAP.get(flag)
    if cid and cid not in solved:
        solved.append(cid)
        session["solved"] = solved
        return True, cid
    return False, cid

def get_score():
    """Points from the CTF track only — guide topics are reviewed, not scored."""
    solved = get_solved()
    return sum(c["points"] for c in CTF_CHALLENGES if c["id"] in solved)


def topics_reviewed():
    solved = set(get_solved())
    return sum(1 for c in GUIDE_TOPICS if c["id"] in solved)


# Characters that ride along on copy-paste from PDFs, terminals and chat apps.
_JUNK_CHARS = dict.fromkeys(map(ord, "\u200b\u200c\u200d\ufeff\u00a0"), None)
_QUOTE_MAP = str.maketrans({"\u2018": "'", "\u2019": "'",
                            "\u201c": '"', "\u201d": '"'})


def normalize_flag(raw):
    """Canonical form for comparison: strips invisible junk, smart quotes and case.

    Beginners lose far more attempts to copy-paste artifacts than to not knowing
    the answer, so format trivia should never be the obstacle.
    """
    text = (raw or "").strip().translate(_JUNK_CHARS).translate(_QUOTE_MAP)
    return " ".join(text.split()).casefold()


def flag_inner(flag):
    """The part inside FLAG{...}, so a wrapper-less answer can be recognized."""
    norm = normalize_flag(flag)
    if norm.startswith("flag{") and norm.endswith("}"):
        return norm[len("flag{"):-1]
    return norm


# Built once: canonical flag -> challenge id, and inner text -> challenge id.
NORM_FLAG_MAP = {normalize_flag(c["flag"]): c["id"] for c in CHALLENGES}
INNER_FLAG_MAP = {flag_inner(c["flag"]): c["id"] for c in CHALLENGES}


def grade_submission(submitted, challenge):
    """Return (is_correct, message) with a useful hint on near-misses."""
    guess = normalize_flag(submitted)
    if not guess:
        return False, "Enter a flag before submitting."

    if guess == normalize_flag(challenge["flag"]):
        return True, ""

    # Right answer, wrong wrapper: "base64_is_not_encryption" with no FLAG{}.
    if flag_inner(guess) == flag_inner(challenge["flag"]):
        return False, ("Right answer, wrong format — wrap it exactly as "
                       "<code>FLAG{...}</code> and submit again.")

    # A valid flag, but for a different challenge.
    other = NORM_FLAG_MAP.get(guess) or INNER_FLAG_MAP.get(flag_inner(guess))
    if other and other != challenge["id"]:
        return False, (f"That's the flag for Challenge {other:02d}, not this one. "
                       "Double-check which challenge you're on.")

    # Looks like a flag but the contents are wrong.
    if guess.startswith("flag{"):
        return False, ("Not quite — the format is right but the contents are wrong. "
                       "Re-check your decoding, then open Training Notes below.")

    return False, ("Incorrect flag. Flags look like <code>FLAG{...}</code> — "
                   "if you found the inner text, include the wrapper.")

# ── Main page template ────────────────────────────────────────────────────────
BASE_STYLE = """
/* Self-hosted so the site renders identically on a locked-down network or an
   offline lab VM, and so no student request leaves for a third party.
   JetBrains Mono, SIL Open Font License — see static/fonts/OFL.txt */
@font-face {
  font-family: 'JetBrains Mono';
  src: url('/static/fonts/JetBrainsMono-Regular.woff2') format('woff2');
  font-weight: 400;
  font-style: normal;
  font-display: swap;
}
@font-face {
  font-family: 'JetBrains Mono';
  src: url('/static/fonts/JetBrainsMono-Bold.woff2') format('woff2');
  font-weight: 700;
  font-style: normal;
  font-display: swap;
}
:root {
  --bg: #05060a;
  --surface: #0d0f18;
  --border: rgba(0,255,157,0.15);
  --neon: #00ff9d;
  --neon2: #2de2ff;
  --text: #c8d0d8;
  --dim: #7c8696;   /* 5.5:1 on --bg — WCAG AA for small text (was #5a6270, 3.3:1) */
  --red: #ff3860;
  --amber: #ffb347;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  background: var(--bg);
  color: var(--text);
  font-family: 'JetBrains Mono', 'Fira Code', monospace;
  min-height: 100vh;
}
a { color: var(--neon); text-decoration: none; }
a:hover { text-decoration: underline; }
/* Skip link — WCAG 2.4.1 Bypass Blocks. Off-screen until focused by keyboard. */
.skip-link {
  position: absolute; left: 0.5rem; top: -3rem;
  z-index: 1000;
  background: var(--neon); color: var(--bg);
  padding: 0.6rem 1rem; border-radius: 4px;
  font-weight: 700; font-size: 0.85rem;
  transition: top 0.15s ease;
}
.skip-link:focus { top: 0.5rem; text-decoration: none; outline: 2px solid var(--neon2); outline-offset: 2px; }
.btn-link {
  display: inline-block;
  padding: 0.3rem 0.8rem;
  border: 1px solid var(--neon);
  border-radius: 4px;
  color: var(--neon);
  font-size: 0.85rem;
}
.btn-link:hover { background: rgba(0,255,157,0.08); text-decoration: none; }
.block-code {
  display: block;
  background: #0a0c14;
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 0.6rem 1rem;
  color: var(--neon2);
  margin: 0.5rem 0;
  white-space: pre-wrap;
  overflow-x: auto;
}
.brand {
  display: inline-flex;
  align-items: baseline;
  gap: 0.6rem;
  text-decoration: none;
  border-radius: 4px;
  padding: 0.15rem 0.3rem;
  margin: -0.15rem -0.3rem;
}
.brand:hover { background: rgba(0,255,157,0.08); text-decoration: none; }
.brand:focus-visible { outline: 2px solid var(--neon); outline-offset: 2px; }
code {
  background: rgba(0,255,157,0.07);
  padding: 0.1rem 0.35rem;
  border-radius: 3px;
  color: var(--neon2);
  font-size: 0.9em;
}
/* Shared site header — one definition for all pages (see SITE_HEADER) */
.site-header {
  border-bottom: 1px solid var(--border);
  padding: 1rem 2rem;
  display: flex;
  align-items: center;
  gap: 1.5rem;
  background: rgba(0,255,157,0.03);
  flex-wrap: wrap;
}
.site-header .stats-chip { margin-left: auto; font-size: 0.8rem; color: var(--dim); }
.site-header .stats-chip b { color: var(--neon); }
.site-header nav { display: flex; gap: 1.2rem; align-items: center; }
/* Vertical padding brings the tap target to >=24px tall — WCAG 2.5.8 Target Size. */
.site-header nav a { font-size: 0.8rem; color: var(--dim); padding: 0.35rem 0; display: inline-block; }
.site-header nav a:hover { color: var(--neon); }
.site-header nav a[aria-current="page"] {
  color: var(--neon);
  border-bottom: 1px solid var(--neon);
  padding-bottom: 2px;
}
.site-header nav a:focus-visible { outline: 2px solid var(--neon); outline-offset: 3px; }
.brand-mark { font-size: 1.3rem; font-weight: 700; color: var(--neon); letter-spacing: 0.05em; }
.brand-sub { color: var(--dim); font-size: 0.75rem; letter-spacing: 0.2em; }
/* Screen-reader-only text (form labels that shouldn't display) */
.visually-hidden {
  position: absolute; width: 1px; height: 1px;
  padding: 0; margin: -1px; overflow: hidden;
  clip: rect(0 0 0 0); white-space: nowrap; border: 0;
}
/* Copy-to-clipboard button on code blocks */
.copy-wrap { position: relative; }
.copy-btn {
  position: absolute; top: 0.4rem; right: 0.4rem;
  background: rgba(0,255,157,0.08);
  border: 1px solid var(--border);
  border-radius: 3px;
  color: var(--dim);
  font-family: inherit;
  font-size: 0.65rem;
  letter-spacing: 0.1em;
  text-transform: uppercase;
  padding: 0.2rem 0.5rem;
  min-height: 24px;   /* WCAG 2.5.8 Target Size (minimum) */
  cursor: pointer;
}
.copy-btn:hover { color: var(--neon); border-color: var(--neon); }
.copy-btn:focus-visible { outline: 2px solid var(--neon); outline-offset: 2px; }
.copy-btn.copied { color: var(--neon); border-color: var(--neon); }
.copy-btn.copy-inline {
  position: static;
  margin-left: 0.35rem;
  vertical-align: middle;
  font-size: 0.6rem;
  padding: 0.1rem 0.35rem;
}
@media (max-width: 600px) {
  .site-header { padding: 0.8rem 1rem; gap: 0.8rem; }
  .site-header .stats-chip { margin-left: 0; order: 3; width: 100%; }
  .brand-sub { display: none; }
  .wrap { padding: 1.2rem 1rem !important; }
  .grid { padding: 1.2rem 1rem !important; }
  .hero { padding: 2rem 1rem 1.5rem !important; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    transition: none !important;
    animation: none !important;
    scroll-behavior: auto !important;
  }
}
"""

# One header for every page. Rendered with {% include %}-style string
# substitution into each template, so a nav change is a one-line change.
# `active` is the page key ("challenges" | "docs" | "instructor"); `show_stats`
# controls the score chip. Challenge totals come from TOTAL_CHALLENGES, never
# a hardcoded 20.
SITE_HEADER = """
<a class="skip-link" href="#main-content">Skip to main content</a>
<header class="site-header">
  <a href="/" class="brand" title="Home" aria-label="Home"><span class="brand-mark">🛡 CYBER</span><span class="brand-sub">TRAINING ACADEMY</span></a>
  {% if show_stats %}
  <span class="stats-chip">
    Guides read: <b>{{ topics_done }}</b> / {{ total_topics }}
    &nbsp;|&nbsp; CTF: <b>{{ score }}</b>{% if total %} / {{ total }}{% endif %} pts
  </span>
  {% endif %}
  <nav>
    <a href="/"{% if active == 'challenges' %} aria-current="page"{% endif %}>Study Guides</a>
    <a href="/docs"{% if active == 'docs' %} aria-current="page"{% endif %}>Documents</a>
    <a href="/links"{% if active == 'links' %} aria-current="page"{% endif %}>Links</a>
    <a href="/theme-ctfs"{% if active == 'theme-ctfs' %} aria-current="page"{% endif %}>Theme CTFs</a>
    {% if active == 'instructor' %}<a href="/instructor" aria-current="page">Instructor</a>{% endif %}
  </nav>
</header>
"""

FAVICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <rect width="64" height="64" rx="12" fill="#05060a"/>
  <path d="M32 7 54 15v16c0 13-9 22-22 26C19 53 10 44 10 31V15L32 7z"
        fill="none" stroke="#00ff9d" stroke-width="4" stroke-linejoin="round"/>
  <path d="M22 32l7 8 14-16" fill="none" stroke="#2de2ff" stroke-width="5"
        stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""

FAVICON_LINK = '<link rel="icon" type="image/svg+xml" href="/favicon.svg">'

INDEX_PAGE = """<!DOCTYPE html><html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cyber Training Academy</title>
""" + FAVICON_LINK + """
<style>
""" + BASE_STYLE + """
.hero {
  padding: 3rem 2rem 2rem;
  text-align: center;
  border-bottom: 1px solid var(--border);
  background: radial-gradient(ellipse 70% 50% at 50% 0%, rgba(0,255,157,0.06), transparent 70%);
}
.hero h1 {
  font-weight: 700;
  font-size: clamp(1.6rem, 4vw, 2.8rem);
  color: var(--neon);
  text-shadow: 0 0 30px rgba(0,255,157,0.4);
  letter-spacing: 0.05em;
  margin-bottom: 0.5rem;
}
.hero p { color: var(--dim); font-size: 0.9rem; letter-spacing: 0.1em; margin-bottom: 1.5rem; }
.progress-bar-wrap {
  max-width: 500px; margin: 0 auto 0.5rem;
  background: rgba(0,255,157,0.1); border-radius: 4px; height: 8px;
}
.progress-bar { height: 8px; background: var(--neon); border-radius: 4px; transition: width 0.5s ease; }
.stats { font-size: 0.78rem; color: var(--dim); }
.track-section {
  max-width: 1100px;
  margin: 2rem auto 0;
  padding: 0 2rem 0.6rem;
  font-size: 0.8rem;
  font-weight: 700;
  letter-spacing: 0.18em;
  text-transform: uppercase;
  color: var(--neon2);
  border-bottom: 1px solid var(--border);
}
.track-section + .tracks { padding-top: 1.2rem; }
.tracks {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(330px, 1fr));
  gap: 1.2rem;
  padding: 2rem;
  max-width: 1100px;
  margin: 0 auto;
}
.track {
  display: block;
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 1.4rem;
  background: var(--surface);
  color: inherit;
  text-decoration: none;
  transition: all 0.2s;
  position: relative;
}
.track:hover {
  border-color: var(--neon);
  box-shadow: 0 0 20px rgba(0,255,157,0.12);
  text-decoration: none;
}
.track:focus-visible { outline: 2px solid var(--neon); outline-offset: 3px; }
.track.done { border-color: rgba(0,255,157,0.45); background: rgba(0,255,157,0.04); }
.track-top { display: flex; align-items: baseline; gap: 0.7rem; margin-bottom: 0.5rem; }
.track-icon { font-size: 1.5rem; }
.track-name { font-size: 1.05rem; font-weight: 700; color: var(--neon); }
.track-level {
  margin-left: auto; font-size: 0.62rem; letter-spacing: 0.15em;
  text-transform: uppercase; color: var(--neon2);
  border: 1px solid rgba(45,226,255,0.3); border-radius: 3px; padding: 0.15rem 0.45rem;
}
.track-blurb { font-size: 0.83rem; line-height: 1.65; color: var(--text); margin-bottom: 1rem; }
.track-bar-wrap { background: rgba(0,255,157,0.1); border-radius: 3px; height: 6px; margin-bottom: 0.5rem; }
.track-bar { height: 6px; background: var(--neon); border-radius: 3px; transition: width 0.5s ease; }
.track-meta { display: flex; font-size: 0.72rem; color: var(--dim); gap: 0.6rem; }
.track-meta .done-tick { color: var(--neon); }
.track-meta .pts { margin-left: auto; color: var(--amber); }
.hero-note {
  max-width: 70ch; margin: 0.6rem auto 1.5rem; color: var(--dim);
  font-size: 0.88rem; line-height: 1.6; letter-spacing: normal;
}
.hero-note a { color: var(--neon); }
</style>
</head>
<body>
<!-- FLAG{source_code_tells_all} -->
""" + SITE_HEADER + """
<main id="main-content">
<div class="hero">
  <h1>Study Guides</h1>
  <p>{{ topics_total }} TOPICS · {{ modules|length }} GUIDES · CYBER CTF CLUB</p>
  <p class="hero-note">Reference material you can read straight through. Each topic explains the
  concept, works a real example, then asks you one question to check it landed — no score, no
  time limit. Looking for flags? The capture-the-flag tracks live on
  <a href="/theme-ctfs">Theme CTFs</a>.</p>
  <div class="progress-bar-wrap"><div class="progress-bar" style="width:{{ pct }}%"></div></div>
  <div class="stats">{{ reviewed }} / {{ topics_total }} topics reviewed &nbsp;·&nbsp; {{ pct }}% complete</div>
</div>

{% if flash %}
<div style="background:rgba(0,255,157,0.08);border:1px solid var(--neon);border-radius:6px;padding:0.8rem 1.5rem;margin:1.5rem 2rem;color:var(--neon);font-size:0.9rem;">
  ✅ {{ flash }}
</div>
{% endif %}
{% if error %}
<div style="background:rgba(255,56,96,0.08);border:1px solid var(--red);border-radius:6px;padding:0.8rem 1.5rem;margin:1.5rem 2rem;color:var(--red);font-size:0.9rem;">
  ❌ {{ error }}
</div>
{% endif %}

{% for sec in sections %}
<h2 class="track-section">{{ sec }}</h2>
<div class="tracks">
{% for m in modules if m.section == sec %}
  <a class="track {% if m.solved == m.count and m.count %}done{% endif %}" href="/module/{{ m.slug }}">
    <div class="track-top">
      <span class="track-icon">{{ m.icon }}</span>
      <span class="track-name">{{ m.name }}</span>
      <span class="track-level">{{ m.level }}</span>
    </div>
    <div class="track-blurb">{{ m.blurb }}</div>
    <div class="track-bar-wrap"><div class="track-bar" style="width:{{ m.pct }}%"></div></div>
    <div class="track-meta">
      <span>{% if m.solved == m.count and m.count %}<span class="done-tick">✓ all reviewed</span>{% else %}{{ m.solved }} / {{ m.count }} reviewed{% endif %}</span>
      <span class="pts">{{ m.count }} topic{{ '' if m.count == 1 else 's' }}</span>
    </div>
  </a>
{% endfor %}
</div>
{% endfor %}
</main>
</body></html>
"""


MODULE_PAGE = """<!DOCTYPE html><html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ module.name }} · Cyber Training Academy</title>
""" + FAVICON_LINK + """
<style>
""" + BASE_STYLE + """
.hero {
  padding: 3rem 2rem 2rem;
  text-align: center;
  border-bottom: 1px solid var(--border);
  background: radial-gradient(ellipse 70% 50% at 50% 0%, rgba(0,255,157,0.06), transparent 70%);
}
.hero h1 {
  font-weight: 700;
  font-size: clamp(1.6rem, 4vw, 2.8rem);
  color: var(--neon);
  text-shadow: 0 0 30px rgba(0,255,157,0.4);
  letter-spacing: 0.05em;
  margin-bottom: 0.5rem;
}
.hero p { color: var(--dim); font-size: 0.9rem; letter-spacing: 0.1em; margin-bottom: 1.5rem; }
.progress-bar-wrap {
  max-width: 500px; margin: 0 auto 0.5rem;
  background: rgba(0,255,157,0.1); border-radius: 4px; height: 8px;
}
.progress-bar {
  height: 8px; background: var(--neon); border-radius: 4px;
  transition: width 0.5s ease;
}
.stats { font-size: 0.78rem; color: var(--dim); margin-bottom: 2rem; }
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
  gap: 1rem;
  padding: 2rem;
  max-width: 1200px;
  margin: 0 auto;
}
.card {
  display: block;
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 1.2rem;
  background: var(--surface);
  cursor: pointer;
  transition: all 0.2s;
  position: relative;
  color: inherit;
  text-decoration: none;
}
.card:hover {
  border-color: var(--neon);
  box-shadow: 0 0 16px rgba(0,255,157,0.12);
  text-decoration: none;
}
.card:focus-visible {
  outline: 2px solid var(--neon);
  outline-offset: 3px;
  border-color: var(--neon);
}
.card.solved { border-color: rgba(0,255,157,0.4); background: rgba(0,255,157,0.03); }
.card-num { font-size: 0.7rem; color: var(--dim); letter-spacing: 0.2em; margin-bottom: 0.4rem; }
.card-title { font-size: 0.95rem; font-weight: 700; color: var(--text); margin-bottom: 0.5rem; }
.card-meta { display: flex; gap: 0.5rem; align-items: center; font-size: 0.72rem; }
.cat-badge {
  padding: 0.15rem 0.5rem;
  border-radius: 3px;
  background: rgba(45,226,255,0.1);
  color: var(--neon2);
  border: 1px solid rgba(45,226,255,0.2);
}
.pts { color: var(--amber); margin-left: auto; }
.solved-badge {
  position: absolute; top: 0.7rem; right: 0.8rem;
  color: var(--neon); font-size: 0.8rem;
}
.cat-row {
  grid-column: 1/-1;
  font-size: 0.7rem;
  letter-spacing: 0.25em;
  color: var(--dim);
  text-transform: uppercase;
  padding: 0.5rem 0 0.2rem;
  border-top: 1px dashed var(--border);
  margin-top: 0.5rem;
}
.cat-row:first-child { border-top: none; margin-top: 0; }
.crumb { font-size: 0.78rem; margin-bottom: 0.8rem; }
.crumb a { color: var(--dim); }
.crumb a:hover { color: var(--neon); }
</style>
</head>
<body>
<!-- FLAG{source_code_tells_all} -->
""" + SITE_HEADER + """
<main id="main-content">
<div class="hero">
  <div class="crumb">{% if module.kind == 'ctf' %}<a href="/theme-ctfs">← Theme CTFs</a>{% else %}<a href="/">← All study guides</a>{% endif %}</div>
  <h1>{{ module.icon }} {{ module.name }}</h1>
  <p>{{ module.blurb }}</p>
  <div class="progress-bar-wrap"><div class="progress-bar" style="width:{{ mod_pct }}%"></div></div>
  <div class="stats">{% if module.kind == 'ctf' %}{{ mod_score }} / {{ mod_points }} points &nbsp;·&nbsp; {{ mod_solved }} / {{ mod_total }} solved{% else %}{{ mod_solved }} / {{ mod_total }} topics reviewed{% endif %} &nbsp;·&nbsp; {{ mod_pct }}% complete</div>
</div>

{% if flash %}
<div style="background:rgba(0,255,157,0.08);border:1px solid var(--neon);border-radius:6px;padding:0.8rem 1.5rem;margin:1.5rem 2rem;color:var(--neon);font-size:0.9rem;">
  ✅ {{ flash }}
</div>
{% endif %}
{% if error %}
<div style="background:rgba(255,56,96,0.08);border:1px solid var(--red);border-radius:6px;padding:0.8rem 1.5rem;margin:1.5rem 2rem;color:var(--red);font-size:0.9rem;">
  ❌ {{ error }}
</div>
{% endif %}

<div class="grid">
{# categories come from CATEGORY_ORDER, derived from CHALLENGES — a new category can't vanish #}
{% for cat in categories %}
  {% set cat_challenges = challenges|selectattr('category','equalto',cat)|list %}
  {% if cat_challenges %}
  <div class="cat-row">{{ cat }}</div>
  {% for c in cat_challenges %}
  <a class="card {% if c.id in solved %}solved{% endif %}" href="/challenge/{{ c.id }}">
    {% if c.id in solved %}<span class="solved-badge">{% if module.kind == 'ctf' %}✓ SOLVED{% else %}✓ REVIEWED{% endif %}</span>{% endif %}
    <div class="card-num">{% if module.kind == 'ctf' %}CHALLENGE{% else %}TOPIC{% endif %} {{ '%02d'|format(c.id) }}</div>
    <div class="card-title">{{ c.title }}</div>
    <div class="card-meta">
      <span class="cat-badge">{{ c.category }}</span>
      {% if module.kind == 'ctf' %}<span class="pts">{{ c.points }} pts</span>{% endif %}
    </div>
  </a>
  {% endfor %}
  {% endif %}
{% endfor %}
</div>
</main>
</body></html>
"""

CHALLENGE_PAGE = """<!DOCTYPE html><html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ c.title }} · Cyber Training Academy</title>
{% if c.source_comment %}<!-- TODO(dev): remove this before the site goes live -- staging flag for QA: {{ c.flag }} -->
{% endif %}""" + FAVICON_LINK + """
<style>
""" + BASE_STYLE + """
.wrap { max-width: 760px; margin: 0 auto; padding: 2rem; }
.back { color: var(--dim); font-size:0.8rem; margin-bottom:1.5rem; display:block; }
.crumb { font-size:0.75rem; color:var(--dim); margin-bottom:0.9rem; }
.crumb a { color:var(--dim); }
.crumb a:hover { color:var(--neon); }
.cnum { font-size:0.72rem; letter-spacing:0.25em; color:var(--dim); margin-bottom:0.4rem; }
.ctitle { font-size:1.5rem; font-weight:700; color:var(--neon); margin-bottom:0.3rem; }
.skill-tag {
  display:inline-block; font-size:0.72rem; padding:0.15rem 0.6rem;
  border:1px solid rgba(45,226,255,0.3); border-radius:3px; color:var(--neon2);
  margin-bottom:1.2rem;
}
.story {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 1.5rem;
  line-height: 1.8;
  font-size: 0.92rem;
  margin-bottom: 1.5rem;
}
.flag-form { display:flex; gap:0.8rem; align-items:center; flex-wrap:wrap; }
.flag-input {
  flex:1; min-width:240px;
  background: #0a0c14;
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 0.6rem 1rem;
  color: var(--text);
  font-family: inherit;
  font-size: 0.9rem;
}
.flag-input:focus { outline:none; border-color:var(--neon); }
.submit-btn {
  padding: 0.6rem 1.5rem;
  background: rgba(0,255,157,0.1);
  border: 1px solid var(--neon);
  border-radius: 4px;
  color: var(--neon);
  font-family: inherit;
  font-size: 0.9rem;
  cursor: pointer;
}
.submit-btn:hover { background: rgba(0,255,157,0.2); }
.solved-banner {
  background: rgba(0,255,157,0.08);
  border: 1px solid var(--neon);
  border-radius:6px; padding:1rem 1.5rem;
  color:var(--neon); margin-bottom:1rem;
  font-size:0.9rem;
}
.error-banner {
  background:rgba(255,56,96,0.08);
  border:1px solid var(--red);
  border-radius:6px; padding:0.8rem 1.2rem;
  color:var(--red); margin-bottom:1rem;
  font-size:0.9rem;
}
.nav-row { display:flex; gap:1rem; margin-top:2rem; }
.nav-btn {
  padding:0.5rem 1.2rem; border:1px solid var(--border);
  border-radius:4px; color:var(--dim); font-size:0.82rem;
}
.nav-btn:hover { border-color:var(--neon); color:var(--neon); text-decoration:none; }
.pts-badge {
  display:inline-block; font-size:0.72rem; padding:0.15rem 0.6rem;
  border:1px solid rgba(255,179,71,0.3); border-radius:3px; color:var(--amber);
  margin-left:0.5rem;
}
/* Cliff notes */
.notes-section {
  margin-top: 1.5rem;
  border: 1px solid rgba(45,226,255,0.2);
  border-radius: 8px;
  overflow: hidden;
}
.notes-toggle {
  width: 100%;
  background: rgba(45,226,255,0.05);
  border: none;
  padding: 0.9rem 1.2rem;
  text-align: left;
  color: var(--neon2);
  font-family: inherit;
  font-size: 0.88rem;
  font-weight: 700;
  cursor: pointer;
  display: flex;
  align-items: center;
  gap: 0.6rem;
  letter-spacing: 0.05em;
}
.notes-toggle:hover { background: rgba(45,226,255,0.09); }
.notes-toggle .chevron { margin-left: auto; transition: transform 0.2s; font-style: normal; }
.notes-toggle.open .chevron { transform: rotate(180deg); }
.notes-body {
  display: none;
  padding: 1.2rem;
  background: rgba(13,15,24,0.6);
}
.notes-body.open { display: block; }
.note-item {
  margin-bottom: 1.2rem;
  padding-bottom: 1.2rem;
  border-bottom: 1px dashed rgba(45,226,255,0.1);
}
.note-item:last-child { margin-bottom: 0; padding-bottom: 0; border-bottom: none; }
.note-label {
  font-size: 0.78rem;
  font-weight: 700;
  color: var(--neon2);
  letter-spacing: 0.1em;
  text-transform: uppercase;
  margin-bottom: 0.4rem;
}
.note-text {
  font-size: 0.88rem;
  line-height: 1.75;
  color: var(--text);
}
/* Progressive hints */
.hints-section { margin-top: 1.5rem; }
.hints-head {
  font-size: 0.78rem; letter-spacing: 0.12em; text-transform: uppercase;
  color: var(--amber); margin-bottom: 0.6rem;
}
.hints-sub { font-size: 0.78rem; color: var(--dim); margin-bottom: 0.8rem; }
.hint {
  border: 1px solid rgba(255,179,71,0.25);
  border-radius: 6px;
  margin-bottom: 0.5rem;
  background: rgba(255,179,71,0.03);
}
.hint > summary {
  cursor: pointer;
  padding: 0.7rem 1rem;
  font-size: 0.85rem;
  color: var(--amber);
  display: flex;
  align-items: center;
  gap: 0.5rem;
  list-style: none;
}
.hint > summary::-webkit-details-marker { display: none; }
.hint > summary::after {
  content: 'reveal';
  margin-left: auto;
  font-size: 0.68rem;
  letter-spacing: 0.15em;
  text-transform: uppercase;
  color: var(--dim);
}
.hint[open] > summary::after { content: 'hide'; }
.hint > summary:hover { background: rgba(255,179,71,0.07); }
.hint > summary:focus-visible { outline: 2px solid var(--amber); outline-offset: 2px; }
.hint-tier {
  font-size: 0.68rem; letter-spacing: 0.15em; text-transform: uppercase;
  border: 1px solid rgba(255,179,71,0.3); border-radius: 3px;
  padding: 0.1rem 0.4rem; color: var(--amber);
}
.hint-body {
  padding: 0 1rem 1rem;
  font-size: 0.88rem;
  line-height: 1.75;
  color: var(--text);
}
/* Post-solve takeaway + next step */
.takeaway {
  margin-top: 0.8rem;
  padding-top: 0.8rem;
  border-top: 1px dashed rgba(0,255,157,0.25);
  color: var(--text);
  font-size: 0.88rem;
  line-height: 1.7;
}
.takeaway b { color: var(--neon); }
.next-cta {
  display: inline-block;
  margin-top: 1rem;
  padding: 0.6rem 1.4rem;
  background: rgba(0,255,157,0.12);
  border: 1px solid var(--neon);
  border-radius: 4px;
  color: var(--neon);
  font-size: 0.9rem;
  font-weight: 700;
}
.next-cta:hover { background: rgba(0,255,157,0.22); text-decoration: none; }
.next-cta:focus-visible { outline: 2px solid var(--neon); outline-offset: 3px; }
/* Further reading */
.reading { margin-top: 1.5rem; font-size: 0.82rem; color: var(--dim); }
.reading-head {
  font-size: 0.72rem; letter-spacing: 0.15em; text-transform: uppercase;
  color: var(--neon2); margin-bottom: 0.5rem;
}
.reading a { color: var(--neon2); }
.reading li { margin-bottom: 0.25rem; list-style: none; }
.reading li::before { content: '📄 '; }
@media (prefers-reduced-motion: reduce) {
  * { transition: none !important; animation: none !important; }
}
</style>
</head>
<body>
""" + SITE_HEADER + """
<main id="main-content">
<div class="wrap">
  <div class="crumb">
    <a href="/">All tracks</a> &nbsp;/&nbsp; <a href="/module/{{ module.slug }}">{{ module.icon }} {{ module.name }}</a>
  </div>
  <div class="cnum">CHALLENGE {{ '%02d'|format(c.id) }} &nbsp;·&nbsp; {{ pos }} of {{ mod_count }} in this track</div>
  <h1 class="ctitle">{{ c.title }} <span class="pts-badge">{{ c.points }} pts</span></h1>
  <div class="skill-tag">🎓 Skill: {{ c.skill }}</div>

  {% if solved %}
  <div class="solved-banner">
    ✅ <b>CHALLENGE SOLVED!</b> +{{ c.points }} points
    {% if c.takeaway %}
    <div class="takeaway"><b>What this means:</b> {{ c.takeaway }}</div>
    {% endif %}
    {% if next_id %}
    <a class="next-cta" href="/challenge/{{ next_id }}">Next: Challenge {{ '%02d'|format(next_id) }} →</a>
    {% else %}
    <a class="next-cta" href="/module/{{ module.slug }}">🏁 {{ module.name }} complete — back to the track</a>
    {% endif %}
  </div>
  {% endif %}
  {% if error %}
  <div class="error-banner">❌ {{ error|safe }}</div>
  {% endif %}

  <div class="story">{{ c.story|safe }}</div>

  <form class="flag-form" method="POST">
    <label class="visually-hidden" for="flag-input">Flag for challenge {{ c.id }}, in the form FLAG&#123;...&#125;</label>
    <input class="flag-input" id="flag-input" name="flag" placeholder="FLAG{...}"
           autocomplete="off" autocapitalize="off" spellcheck="false"
           {% if solved %}disabled{% endif %}>
    <button class="submit-btn" type="submit" {% if solved %}disabled{% endif %}>Submit Flag</button>
  </form>

  {% if c.hints and not solved %}
  <div class="hints-section">
    <div class="hints-head">💡 Stuck? Hints</div>
    <div class="hints-sub">Open them one at a time — try the nudge before the answer. You learn it by finding it.</div>
    {% for label, text in c.hints %}
    <details class="hint">
      <summary><span class="hint-tier">{{ loop.index }}</span> {{ label }}</summary>
      <div class="hint-body">{{ text|safe }}</div>
    </details>
    {% endfor %}
  </div>
  {% endif %}

  {% if c.docs %}
  <div class="reading">
    <div class="reading-head">Further reading</div>
    <ul>
      {% for d in c.docs %}
      <li><a href="/docs/{{ d|urlencode }}" target="_blank" rel="noopener">{{ d.rsplit('.', 1)[0].replace('_', ' ') }}</a></li>
      {% endfor %}
    </ul>
  </div>
  {% endif %}

  {% if c.notes %}
  <div class="notes-section">
    <button class="notes-toggle {% if solved %}open{% endif %}" onclick="toggleNotes(this)"
            aria-expanded="{{ 'true' if solved else 'false' }}" aria-controls="notes-body">
      📖 &nbsp;Training Notes — Key Concepts for This Challenge
      <i class="chevron">▼</i>
    </button>
    <div class="notes-body {% if solved %}open{% endif %}" id="notes-body">
      {% for label, text in c.notes %}
      <div class="note-item">
        <div class="note-label">{{ label }}</div>
        <div class="note-text">{{ text|safe }}</div>
      </div>
      {% endfor %}
    </div>
  </div>
  {% endif %}

  <div class="nav-row">
    {% if prev_id %}
    <a href="/challenge/{{ prev_id }}" class="nav-btn">← Challenge {{ '%02d'|format(prev_id) }}</a>
    {% endif %}
    <a href="/module/{{ module.slug }}" class="nav-btn" style="margin-left:auto;">{{ module.icon }} {{ module.name }}</a>
    {% if next_id %}
    <a href="/challenge/{{ next_id }}" class="nav-btn">Challenge {{ '%02d'|format(next_id) }} →</a>
    {% endif %}
  </div>
</div>
<script>
// Add a copy button to every code block and inline <code> long enough to be
// worth copying. Progressive enhancement: without JS the page is unchanged.
(function addCopyButtons() {
  const targets = Array.from(document.querySelectorAll('.block-code'));
  document.querySelectorAll('.story code, .hint-body code, .note-text code').forEach(el => {
    if (el.textContent.trim().length >= 12) targets.push(el);
  });
  targets.forEach(el => {
    if (el.dataset.copyReady) return;
    el.dataset.copyReady = '1';
    const isBlock = el.classList.contains('block-code');
    const copyText = el.textContent.trim();
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'copy-btn';
    btn.textContent = 'copy';
    btn.setAttribute('aria-label', 'Copy to clipboard');
    btn.addEventListener('click', async (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      try {
        await navigator.clipboard.writeText(copyText);
      } catch (err) {
        const ta = document.createElement('textarea');
        ta.value = copyText;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
      btn.textContent = 'copied';
      btn.classList.add('copied');
      setTimeout(() => { btn.textContent = 'copy'; btn.classList.remove('copied'); }, 1500);
    });
    if (isBlock) {
      const wrap = document.createElement('div');
      wrap.className = 'copy-wrap';
      el.parentNode.insertBefore(wrap, el);
      wrap.appendChild(el);
      wrap.appendChild(btn);
    } else {
      btn.classList.add('copy-inline');
      el.insertAdjacentElement('afterend', btn);
    }
  });
})();

function toggleNotes(btn) {
  const body = document.getElementById('notes-body');
  const isOpen = body.classList.contains('open');
  body.classList.toggle('open', !isOpen);
  btn.classList.toggle('open', !isOpen);
  btn.setAttribute('aria-expanded', String(!isOpen));
}
</script>
</main>
</body></html>
"""


# ── Study-guide topic page ────────────────────────────────────────────────────
# Same material as a challenge page, re-ordered to read as a reference chapter:
# concept first, then a worked example, then the reasoning steps, then one
# ungraded question to check it landed. Built from CHALLENGE_PAGE's head so the
# two pages share one stylesheet — edit the CSS once, in CHALLENGE_PAGE.
_MAIN = '<main id="main-content">'
GUIDE_PAGE = CHALLENGE_PAGE.split(_MAIN)[0] + _MAIN + """
<style>
.guide-sec { margin: 2rem 0 0; }
.guide-h { font-size: 0.78rem; letter-spacing: 0.12em; text-transform: uppercase;
           color: var(--neon); border-bottom: 1px solid var(--border);
           padding-bottom: 0.4rem; margin-bottom: 0.9rem; }
.guide-lead { color: var(--dim); font-size: 0.88rem; margin: -0.4rem 0 1rem; }
.concept { background: var(--surface); border: 1px solid var(--border);
           border-radius: 6px; padding: 1rem 1.2rem; margin-bottom: 0.8rem; }
.concept-label { color: var(--neon2); font-weight: 700; font-size: 0.92rem;
                 margin-bottom: 0.35rem; }
.concept-text { color: var(--text); font-size: 0.92rem; line-height: 1.65; }
.answer-box { background: rgba(0,255,157,0.06); border: 1px solid var(--border);
              border-radius: 6px; padding: 0.9rem 1.2rem; margin-top: 0.9rem; }
.answer-box code { color: var(--neon); font-size: 1rem; }
.reviewed-banner { background: rgba(0,255,157,0.08); border: 1px solid var(--neon);
                   border-radius: 6px; padding: 1rem 1.3rem; margin: 1.2rem 0;
                   color: var(--neon); font-size: 0.92rem; }
</style>
<div class="wrap">
  <div class="crumb">
    <a href="/">All study guides</a> &nbsp;/&nbsp; <a href="/module/{{ module.slug }}">{{ module.icon }} {{ module.name }}</a>
  </div>
  <div class="cnum">TOPIC {{ '%02d'|format(c.id) }} &nbsp;·&nbsp; {{ pos }} of {{ mod_count }} in this guide</div>
  <h1 class="ctitle">{{ c.title }}</h1>
  <div class="skill-tag">🎓 What you&#39;ll be able to do: {{ c.skill }}</div>

  {% if solved %}
  <div class="reviewed-banner">
    ✅ <b>Reviewed.</b>
    {% if c.takeaway %}<div class="takeaway"><b>What this means:</b> {{ c.takeaway }}</div>{% endif %}
    {% if next_id %}
    <a class="next-cta" href="/challenge/{{ next_id }}">Next topic: {{ '%02d'|format(next_id) }} →</a>
    {% else %}
    <a class="next-cta" href="/module/{{ module.slug }}">🏁 End of {{ module.name }} — back to the guide</a>
    {% endif %}
  </div>
  {% endif %}

  {% if c.notes %}
  <div class="guide-sec">
    <div class="guide-h">The concept</div>
    {% for label, text in c.notes %}
    <div class="concept">
      <div class="concept-label">{{ label }}</div>
      <div class="concept-text">{{ text|safe }}</div>
    </div>
    {% endfor %}
  </div>
  {% endif %}

  <div class="guide-sec">
    <div class="guide-h">Worked example</div>
    <div class="story">{{ c.story|safe }}</div>
  </div>

  {% if c.hints %}
  <div class="guide-sec">
    <div class="guide-h">Working it through</div>
    <p class="guide-lead">Try it yourself first — open these one at a time. Retrieving it
    yourself is what makes it stick.</p>
    {% for label, text in c.hints %}
    <details class="hint">
      <summary><span class="hint-tier">{{ loop.index }}</span> {{ label }}</summary>
      <div class="hint-body">{{ text|safe }}</div>
    </details>
    {% endfor %}
  </div>
  {% endif %}

  <div class="guide-sec">
    <div class="guide-h">Check yourself</div>
    <p class="guide-lead">Nothing is scored here. Answer from memory if you can &mdash; the
    <code>FLAG&#123;&#125;</code> wrapper is optional on a study guide, so the bare answer counts.</p>
    {% if error %}<div class="error-banner">❌ {{ error|safe }}</div>{% endif %}
    <form class="flag-form" method="POST">
      <label class="visually-hidden" for="flag-input">Your answer for topic {{ c.id }}</label>
      <input class="flag-input" id="flag-input" name="flag" placeholder="your answer"
             autocomplete="off" autocapitalize="off" spellcheck="false"
             {% if solved %}disabled{% endif %}>
      <button class="submit-btn" type="submit" {% if solved %}disabled{% endif %}>Check answer</button>
    </form>
    {% if attempted and not solved %}
    <div class="answer-box">
      <details>
        <summary>Show the answer</summary>
        <p style="margin-top:0.6rem"><code>{{ c.flag }}</code></p>
        {% if c.takeaway %}<p style="color:var(--dim);font-size:0.88rem">{{ c.takeaway }}</p>{% endif %}
      </details>
    </div>
    {% endif %}
  </div>

  {% if c.docs %}
  <div class="reading">
    <div class="reading-head">Further reading</div>
    <ul>
      {% for d in c.docs %}
      <li><a href="/docs/{{ d|urlencode }}" target="_blank" rel="noopener">{{ d.rsplit('.', 1)[0].replace('_', ' ') }}</a></li>
      {% endfor %}
    </ul>
  </div>
  {% endif %}

  <div class="nav-row">
    {% if prev_id %}<a href="/challenge/{{ prev_id }}" class="nav-btn">← Topic {{ '%02d'|format(prev_id) }}</a>{% endif %}
    <a href="/module/{{ module.slug }}" class="nav-btn" style="margin-left:auto;">{{ module.icon }} {{ module.name }}</a>
    {% if next_id %}<a href="/challenge/{{ next_id }}" class="nav-btn">Topic {{ '%02d'|format(next_id) }} →</a>{% endif %}
  </div>
</div>
</main>
</body></html>
"""


DOCS_PAGE = """<!DOCTYPE html><html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Documents · Cyber Training Academy</title>
""" + FAVICON_LINK + """
<style>
""" + BASE_STYLE + """
.wrap { max-width: 760px; margin: 0 auto; padding: 2rem; }
.page-title { font-size:1.5rem; font-weight:700; color:var(--neon); margin-bottom:0.3rem; }
.page-sub { color:var(--dim); font-size:0.85rem; margin-bottom:1.5rem; }
.doc-row {
  display:flex; align-items:center; gap:1rem;
  background:var(--surface); border:1px solid var(--border); border-radius:6px;
  padding:0.8rem 1rem; margin-bottom:0.6rem;
}
.doc-name { color:var(--text); flex:1; }
.doc-ext { color:var(--dim); font-size:0.72rem; letter-spacing:0.15em; }
.empty { color:var(--dim); font-size:0.85rem; }
</style>
</head>
<body>
""" + SITE_HEADER + """
<main id="main-content">
<div class="wrap">
  <h1 class="page-title">Documents</h1>
  <div class="page-sub">One-pagers and reference material for the club.</div>
  {% for d in docs %}
  <div class="doc-row">
    <span class="doc-name">{{ d.title }}</span>
    <span class="doc-ext">{{ d.ext }}</span>
    <a class="btn-link" href="/docs/{{ d.filename|urlencode }}" target="_blank" rel="noopener">Open</a>
  </div>
  {% else %}
  <p class="empty">No documents yet.</p>
  {% endfor %}
</div>
</main>
</body></html>
"""

LINKS_PAGE = """<!DOCTYPE html><html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Links · Cyber Training Academy</title>
""" + FAVICON_LINK + """
<style>
""" + BASE_STYLE + """
.wrap { max-width: 760px; margin: 0 auto; padding: 2rem; }
.page-title { font-size:1.5rem; font-weight:700; color:var(--neon); margin-bottom:0.3rem; }
.page-sub { color:var(--dim); font-size:0.85rem; margin-bottom:1.5rem; }
.link-group {
  color:var(--neon2); font-size:0.95rem; font-weight:700; letter-spacing:0.04em;
  margin:1.6rem 0 0.7rem;
}
.link-group:first-of-type { margin-top:0; }
.link-row {
  display:flex; align-items:baseline; gap:0.8rem; flex-wrap:wrap;
  background:var(--surface); border:1px solid var(--border); border-radius:6px;
  padding:0.8rem 1rem; margin-bottom:0.6rem;
}
.link-name { color:var(--text); font-weight:700; }
.link-row .btn-link { margin-left:auto; }
.link-desc { color:var(--dim); font-size:0.85rem; flex-basis:100%; margin-top:0.2rem; }
.empty { color:var(--dim); font-size:0.85rem; }
</style>
</head>
<body>
""" + SITE_HEADER + """
<main id="main-content">
<div class="wrap">
  <h1 class="page-title">Links</h1>
  <div class="page-sub">Curated external resources — tools, references and practice sites. Each opens in a new tab.</div>
  {% for category, links in groups %}
  {% if show_headings %}<div class="link-group">{{ category }}</div>{% endif %}
  {% for l in links %}
  <div class="link-row">
    <span class="link-name">{{ l.title }}</span>
    <a class="btn-link" href="{{ l.url }}" target="_blank" rel="noopener noreferrer">Open →</a>
    {% if l.description %}<span class="link-desc">{{ l.description }}</span>{% endif %}
  </div>
  {% endfor %}
  {% else %}
  <p class="empty">No links yet.</p>
  {% endfor %}
</div>
</main>
</body></html>
"""

THEME_CTFS_PAGE = """<!DOCTYPE html><html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Theme CTFs \u00b7 Cyber Training Academy</title>
""" + FAVICON_LINK + """
<style>
""" + BASE_STYLE + """
.wrap { max-width: 760px; margin: 0 auto; padding: 2rem; }
.page-title { font-size:1.5rem; font-weight:700; color:var(--neon); margin-bottom:0.3rem; }
.page-sub { color:var(--dim); font-size:0.85rem; margin-bottom:1.5rem; }
.game-card {
  background:var(--surface); border:1px solid var(--border); border-radius:6px;
  padding:1rem 1.2rem; margin-bottom:0.9rem;
}
.game-head { display:flex; align-items:baseline; gap:0.8rem; flex-wrap:wrap; }
.game-title { color:var(--text); font-size:1.1rem; font-weight:700; }
.game-tag { color:var(--neon2); font-size:0.8rem; }
.game-blurb { color:var(--dim); font-size:0.88rem; margin:0.6rem 0 0.9rem; }
.empty { color:var(--dim); font-size:0.85rem; }
</style>
</head>
<body>
""" + SITE_HEADER + """
<main id="main-content">
<div class="wrap">
  <h1 class="page-title">Theme CTFs</h1>
  <div class="page-sub">Standalone, story-driven CTFs. Each opens in its own page; progress is saved in your browser.</div>
  {% for t in ctfs %}
  <div class="game-card">
    <div class="game-head">
      <span class="game-title">{{ t.title }}</span>
      {% if t.tagline %}<span class="game-tag">{{ t.tagline }}</span>{% endif %}
    </div>
    <div class="game-blurb">{{ t.blurb|safe }}</div>
    <a class="btn-link" href="{{ t.url if t.url else '/theme-ctfs/' + t.slug|urlencode }}"
       {% if not t.same_tab %}target="_blank" rel="noopener"{% endif %}>Enter &rarr;</a>
  </div>
  {% else %}
  <p class="empty">No theme CTFs yet.</p>
  {% endfor %}
</div>
</main>
</body></html>
"""

SPLASH_PAGE = """<!DOCTYPE html><html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Hold On \u00b7 Cyber Training Academy</title>
""" + FAVICON_LINK + """
<style>
""" + BASE_STYLE + """
.gate { max-width: 720px; margin: 0 auto; padding: 3rem 2rem 4rem; }
.tag {
  display:inline-block; font-size:0.7rem; letter-spacing:0.25em; color:var(--amber);
  border:1px solid rgba(255,179,71,0.4); border-radius:3px; padding:0.25rem 0.6rem; margin-bottom:1.5rem;
}
.gate h1 { font-size:1.9rem; line-height:1.25; color:var(--amber); margin-bottom:1.2rem; }
.gate p { line-height:1.7; margin-bottom:1.1rem; font-size:0.95rem; }
.gate strong { color:var(--text); }
.urlbar {
  background:#0a0c14; border:1px solid var(--border); border-radius:6px;
  padding:0.9rem 1rem; margin:1.5rem 0; font-size:0.9rem; color:var(--dim);
  overflow-wrap:anywhere;
}
.urlbar b { color:var(--red); }
.checklist {
  background:var(--surface); border:1px solid var(--border); border-left:3px solid var(--neon);
  border-radius:6px; padding:1.2rem 1.4rem; margin:1.8rem 0;
}
.checklist h2 { font-size:0.75rem; letter-spacing:0.2em; color:var(--neon); margin-bottom:0.9rem; }
.checklist li { list-style:none; margin-bottom:0.7rem; font-size:0.88rem; line-height:1.55; padding-left:1.6rem; position:relative; }
.checklist li:last-child { margin-bottom:0; }
.checklist li:before { content:"\u2713"; position:absolute; left:0; color:var(--neon); }
.warnbox {
  background:rgba(255,56,96,0.06); border:1px solid rgba(255,56,96,0.3);
  border-radius:6px; padding:1.1rem 1.3rem; margin:1.8rem 0; font-size:0.88rem; line-height:1.6;
}
.warnbox h2 { font-size:0.75rem; letter-spacing:0.2em; color:var(--red); margin-bottom:0.7rem; }
.enter-btn {
  font-family:inherit; font-size:0.95rem; font-weight:700; cursor:pointer;
  background:transparent; border:1px solid var(--neon); color:var(--neon);
  border-radius:4px; padding:0.8rem 1.4rem; margin-top:0.5rem;
}
.enter-btn:hover { background:rgba(0,255,157,0.1); }
.kicker { color:var(--dim); font-size:0.78rem; line-height:1.6; margin-top:1.5rem; }
</style>
</head>
<body>
<main id="main-content">
<div class="gate">
  <div class="tag">\u26a0 STOP \u00b7 READ \u00b7 THEN PROCEED</div>
  <h1>You just clicked a link to a site called<br>&ldquo;should I click this link?&rdquo;</h1>

  <p>And you clicked it. Immediately. Without checking.</p>

  <p><strong>Good news:</strong> you're in the right place \u2014 this really is the Cyber
  Training Academy range. <strong>Bad news:</strong> you didn't know that when you clicked.
  That's the whole lesson, and you just lived it.</p>

  <div class="urlbar">
    Look at what you actually loaded:<br><br>
    https://ctf.<b>shouldiclickthislink.com</b>/
  </div>

  <p>If a domain has to <em>ask</em> whether you should trust it, that is not a
  recommendation. Real attackers won't be this honest with you.</p>

  <div class="checklist">
    <h2>BEFORE YOU CLICK \u2014 EVERY TIME</h2>
    <ul>
      <li>Hover first and read the <strong>real</strong> destination. Link text lies; the URL doesn't.</li>
      <li>Read the domain <strong>right to left</strong>. In <code>login.microsoft.evil.com</code>, the owner is <code>evil.com</code>.</li>
      <li>Watch for lookalikes: <code>rn</code> vs <code>m</code>, <code>0</code> vs <code>O</code>, extra hyphens, bonus subdomains.</li>
      <li>Unexpected attachment, urgent tone, or a request for credentials? Treat it as hostile until proven otherwise.</li>
      <li>Anything touching money, passwords, or MFA: <strong>verify out-of-band</strong>. Phone the person. Don't reply to the email.</li>
      <li>Not sure? <strong>Don't click \u2014 report it.</strong> Nobody has ever been fired for reporting a phish.</li>
    </ul>
  </div>

  <div class="warnbox">
    <h2>ABOUT THIS TRAINING RANGE</h2>
    Everything past this point is <strong>deliberately broken on purpose</strong> \u2014 weak
    cookies, default passwords, SQL injection, command injection, secrets sitting in plain
    sight. It is a lab. Nothing here reflects how a healthy production site behaves, and
    none of these techniques belong on a system you don't have written permission to test.
  </div>

  <p>Now go break it \u2014 on purpose, in here, where it's allowed.</p>

  <form method="post" action="/welcome">
    <button class="enter-btn" type="submit">I read it. I verified the domain. Let me in \u2192</button>
  </form>

  <p class="kicker">
    This page exists because the fastest way to un-train a user is to reward them for
    clicking. If this link had been real, the right move was to close the tab.
  </p>
</div>
</main>
</body></html>
"""

INSTRUCTOR_PAGE = """<!DOCTYPE html><html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Instructor View · Cyber Training Academy</title>
""" + FAVICON_LINK + """
<style>
""" + BASE_STYLE + """
.wrap { max-width: 960px; margin: 0 auto; padding: 2rem; }
.page-title { font-size:1.5rem; font-weight:700; color:var(--neon); margin-bottom:0.3rem; }
.page-sub { color:var(--dim); font-size:0.85rem; margin-bottom:1.5rem; line-height:1.7; }
.tiles { display:flex; gap:1rem; flex-wrap:wrap; margin-bottom:1.8rem; }
.tile {
  background:var(--surface); border:1px solid var(--border);
  border-radius:8px; padding:1rem 1.3rem; min-width:150px;
}
.tile-num { font-size:1.6rem; font-weight:700; color:var(--neon); }
.tile-lbl { font-size:0.7rem; letter-spacing:0.15em; text-transform:uppercase; color:var(--dim); }
table { width:100%; border-collapse:collapse; font-size:0.82rem; }
th {
  text-align:left; padding:0.6rem 0.7rem; color:var(--dim);
  font-size:0.68rem; letter-spacing:0.15em; text-transform:uppercase;
  border-bottom:1px solid var(--border); font-weight:400;
}
td { padding:0.6rem 0.7rem; border-bottom:1px solid rgba(0,255,157,0.06); }
tr:hover td { background:rgba(0,255,157,0.03); }
.c-id { color:var(--dim); }
.c-title { color:var(--text); }
.bar-wrap { background:rgba(255,56,96,0.12); border-radius:3px; height:6px; min-width:60px; }
.bar { height:6px; border-radius:3px; background:var(--red); }
.num { text-align:right; font-variant-numeric:tabular-nums; }
.hot { color:var(--red); font-weight:700; }
.empty { color:var(--dim); font-size:0.85rem; padding:2rem 0; }
.privacy {
  margin-top:2rem; padding:1rem 1.2rem; font-size:0.78rem; line-height:1.7;
  color:var(--dim); border:1px dashed var(--border); border-radius:6px;
}
</style>
</head>
<body>
""" + SITE_HEADER + """
<main id="main-content">
<div class="wrap">
  <h1 class="page-title">Instructor View</h1>
  <div class="page-sub">
    Which challenge is burning the room. Sorted by failed attempts per solve, hardest first.
  </div>

  <div class="tiles">
    <div class="tile"><div class="tile-num">{{ sessions }}</div><div class="tile-lbl">Sessions started</div></div>
    <div class="tile"><div class="tile-num">{{ total_attempts }}</div><div class="tile-lbl">Flag attempts</div></div>
    <div class="tile"><div class="tile-num">{{ total_solves }}</div><div class="tile-lbl">Solves</div></div>
    <div class="tile"><div class="tile-num">{{ overall_rate }}%</div><div class="tile-lbl">Success rate</div></div>
  </div>

  {% if total_attempts %}
  <table>
    <caption class="visually-hidden">Per-challenge attempts and solves, hardest first.</caption>
    <thead>
      <tr>
        <th scope="col">#</th><th scope="col">Challenge</th><th scope="col">Category</th>
        <th scope="col" class="num">Attempts</th><th scope="col" class="num">Solves</th>
        <th scope="col" class="num">Failed</th><th scope="col" class="num">Fails / solve</th><th scope="col">Friction</th>
      </tr>
    </thead>
    <tbody>
    {% for r in rows %}
      <tr>
        <td class="c-id">{{ '%02d'|format(r.id) }}</td>
        <td class="c-title">{{ r.title }}</td>
        <td style="color:var(--neon2)">{{ r.category }}</td>
        <td class="num">{{ r.attempts }}</td>
        <td class="num">{{ r.solves }}</td>
        <td class="num">{{ r.failures }}</td>
        <td class="num {% if r.friction >= 2 %}hot{% endif %}">{{ r.friction }}</td>
        <td>
          {% if max_friction %}
          <div class="bar-wrap"><div class="bar" style="width:{{ (r.friction / max_friction * 100)|round|int }}%"></div></div>
          {% endif %}
        </td>
      </tr>
    {% endfor %}
    </tbody>
  </table>
  {% else %}
  <p class="empty">No attempts recorded yet. Numbers appear as students submit flags.</p>
  {% endif %}

  <div class="privacy">
    <b>What this does and doesn't collect.</b> Counters are aggregate and anonymous
    &mdash; attempts and solves per challenge, plus how many sessions started. No
    identities, no submitted values, nothing written to disk. Everything lives in
    process memory and resets when the container restarts, so these numbers cover
    the current meeting only.
  </div>
</div>
</main>
</body></html>
"""


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route("/welcome", methods=["GET", "POST"])
def welcome():
    """Phishing-awareness splash. POST (a button, not a link) acknowledges it."""
    if request.method == "POST":
        if not session.get("warned"):
            record_session()
        session["warned"] = True
        return redirect(url_for("index"))
    return render_template_string(SPLASH_PAGE, **header_ctx("challenges", show_stats=False))


@app.route("/")
def index():
    if not session.get("warned"):
        return redirect(url_for("welcome"))
    done = topics_reviewed()
    pct = round(done / TOTAL_TOPICS * 100) if TOTAL_TOPICS else 0
    guides = module_progress(GUIDE_MODULES)
    sections = [sec for sec in SECTION_ORDER
                if any(m["section"] == sec for m in GUIDE_MODULES)]
    return render_template_string(INDEX_PAGE,
        modules=guides, sections=sections, pct=pct,
        reviewed=done, topics_total=TOTAL_TOPICS,
        flash=request.args.get("flash", ""), error=request.args.get("error", ""),
        **header_ctx("challenges"))


@app.route("/module/<slug>")
def module(slug):
    if not session.get("warned"):
        return redirect(url_for("welcome"))
    m = MODULE_BY_SLUG.get(slug)
    if not m:
        return redirect(url_for("index"))
    solved = get_solved()
    chs = module_challenges(slug)
    pts = sum(c["points"] for c in chs)
    earned = sum(c["points"] for c in chs if c["id"] in solved)
    # Categories in this track only, in first-appearance order.
    cats = list(dict.fromkeys(c["category"] for c in chs))
    return render_template_string(MODULE_PAGE,
        module=m, challenges=chs, solved=solved, categories=cats,
        mod_score=earned, mod_points=pts,
        mod_solved=sum(1 for c in chs if c["id"] in solved), mod_total=len(chs),
        mod_pct=(round(sum(1 for c in chs if c["id"] in solved) / len(chs) * 100)
                 if m.get("kind") != "ctf" and chs
                 else (round(earned / pts * 100) if pts else 0)),
        flash=request.args.get("flash", ""), error=request.args.get("error", ""),
        **header_ctx("challenges"))


@app.route("/challenge/<int:cid>", methods=["GET", "POST"])
def challenge(cid):
    c = next((x for x in CHALLENGES if x["id"] == cid), None)
    if not c:
        return "Challenge not found", 404
    solved_ids = get_solved()
    already_solved = cid in solved_ids
    guide = is_guide(c)
    error = ""
    attempted = False
    if request.method == "POST":
        submitted = request.form.get("flag", "")
        is_correct, message = grade_submission(submitted, c)
        # On a study-guide topic the FLAG{} wrapper is CTF trivia, not the point:
        # the bare answer counts. The CTF track still requires the exact format.
        if guide and not is_correct and \
                flag_inner(submitted) == flag_inner(c["flag"]) and flag_inner(submitted):
            is_correct, message = True, ""
        attempted = bool(normalize_flag(submitted))
        # Count the attempt only if this is a genuine try, not a re-submit of an
        # already-solved challenge, and skip empty submissions.
        if not already_solved and attempted:
            record_attempt(cid, is_correct)
        if is_correct:
            mark_solved(c["flag"])
            already_solved = True
        else:
            error = message
    prev_id, next_id, pos, mod_count = module_neighbours(c)
    return render_template_string(GUIDE_PAGE if guide else CHALLENGE_PAGE,
        c=c, solved=already_solved, error=error, attempted=attempted,
        module=MODULE_BY_SLUG.get(c["module"], MODULES[0]),
        prev_id=prev_id, next_id=next_id, pos=pos, mod_count=mod_count,
        **header_ctx("challenges"))


@app.route("/instructor")
def instructor():
    """Anonymous aggregate view: which challenge is burning the room.

    Deliberately NOT token-gated — the whole site sits behind one shared
    nginx basic-auth password, and the data here is anonymous aggregate with
    nothing per-student in it, so students seeing "19 is hard for everyone"
    is harmless (arguably reassuring).
    """
    rows = stats_rows()
    total_attempts = sum(r["attempts"] for r in rows)
    total_solves = sum(r["solves"] for r in rows)
    return render_template_string(
        INSTRUCTOR_PAGE,
        rows=rows,
        sessions=SESSION_COUNT["total"],
        total_attempts=total_attempts,
        total_solves=total_solves,
        overall_rate=round(total_solves / total_attempts * 100) if total_attempts else 0,
        max_friction=max((r["friction"] for r in rows), default=0) or 0,
        **header_ctx("instructor"),
    )


# ── Favicon ───────────────────────────────────────────────────────────
@app.route("/favicon.svg")
def favicon_svg():
    return Response(FAVICON_SVG, mimetype="image/svg+xml",
                    headers={"Cache-Control": "public, max-age=86400"})


@app.route("/favicon.ico")
def favicon_ico():
    # Browsers request /favicon.ico for pages without an explicit <link>.
    return redirect(url_for("favicon_svg"))


# ── File downloads ────────────────────────────────────────────────────────────
@app.route("/files/<path:filename>")
def files(filename):
    # Only student-facing challenge artifacts are downloadable. The generator
    # scripts (generate.py, pcapgen.py) live in this same directory and contain
    # plaintext flags for ~18 challenges, so serving them here handed out more
    # than half the answer key to anyone who guessed the filename. Block build
    # sources by extension rather than allow-listing, so a new .py never leaks.
    if os.path.splitext(filename)[1].lower() in (".py", ".pyc"):
        return "Not found", 404
    return send_from_directory(FILES_DIR, filename)


# ── Documents ─────────────────────────────────────────────────────────────────
@app.route("/docs")
def docs():
    names = sorted(os.listdir(DOCS_DIR)) if os.path.isdir(DOCS_DIR) else []
    entries = []
    for name in names:
        if name.startswith(".") or not os.path.isfile(os.path.join(DOCS_DIR, name)):
            continue
        stem, ext = os.path.splitext(name)
        entries.append({"filename": name,
                        "title": stem.replace("_", " ").replace("-", " "),
                        "ext": ext.lstrip(".").upper()})
    return render_template_string(DOCS_PAGE, docs=entries, **header_ctx("docs"))


@app.route("/docs/<path:filename>")
def doc_file(filename):
    return send_from_directory(DOCS_DIR, filename)


@app.route("/links")
def links():
    groups = grouped_links()
    show_headings = len(groups) > 1 or (
        len(groups) == 1 and groups[0][0] != DEFAULT_LINK_CATEGORY
    )
    return render_template_string(
        LINKS_PAGE, groups=groups, show_headings=show_headings, **header_ctx("links")
    )


@app.route("/theme-ctfs")
def theme_ctfs():
    return render_template_string(THEME_CTFS_PAGE, ctfs=THEME_CTFS, **header_ctx("theme-ctfs"))


@app.route("/theme-ctfs/<slug>")
def theme_ctf(slug):
    t = THEME_CTFS_BY_SLUG.get(slug)
    if not t:
        return "CTF not found", 404
    # Link-only entries (e.g. the server-rendered CTF Foundations track) carry a
    # url instead of a file; send anyone who guesses the slug to the real page.
    if not t.get("file"):
        return redirect(t.get("url") or url_for("theme_ctfs"))
    return send_from_directory(THEME_CTFS_DIR, t["file"])


# ── Challenge 5: header endpoint ──────────────────────────────────────────────
@app.route("/header-challenge")
def header_challenge():
    r = Response(
        "<h2 style='font-family:monospace;color:#00ff9d;'>Check the response headers on this request!</h2>"
        "<p style='font-family:monospace;color:#888;'>Use curl -I or browser DevTools → Network → Headers</p>",
        content_type="text/html"
    )
    r.headers["X-Flag"] = "FLAG{http_headers_talk_too_much}"
    r.headers["X-Hint"] = "You found the right header!"
    return r


# ── Challenge 10: cookie auth ─────────────────────────────────────────────────
@app.route("/cookie-challenge")
def cookie_challenge():
    role = request.cookies.get("role", "guest")
    if role == "admin":
        body = f"<h2>Welcome, Admin!</h2><p>Flag: <code>FLAG{{cookies_are_not_auth}}</code></p>"
    else:
        body = "<h2>Welcome, guest.</h2><p>You don't have access to the admin area.</p><p>Hint: Try changing your <code>role</code> cookie to <code>admin</code>.</p>"
    resp = Response(f"""<!DOCTYPE html><html><head>
    <link href='/static/fonts.css' rel='stylesheet'>
    <style>body{{background:#05060a;color:#c8d0d8;font-family:'JetBrains Mono',monospace;padding:2rem;}}
    code{{background:rgba(0,255,157,0.1);padding:0.2rem 0.4rem;border-radius:3px;color:#2de2ff;}}
    h2{{color:#00ff9d;}}</style></head><body>{body}
    <p style='margin-top:1rem'><a href='/' style='color:#5a6270;font-size:0.85rem;'>← Back to challenges</a></p>
    </body></html>""", content_type="text/html")
    if not request.cookies.get("role"):
        resp.set_cookie("role", "guest")
    return resp


# ── Challenge 11: URL param ───────────────────────────────────────────────────
@app.route("/param-challenge")
def param_challenge():
    user = request.args.get("user", "guest")
    if user == "admin":
        msg = f"<h2>Admin Panel</h2><p>Flag: <code>FLAG{{url_params_are_not_access_control}}</code></p>"
    else:
        msg = f"<h2>Hello, {user}!</h2><p>You're logged in as <b>{user}</b>. Only admins can see the flag.</p>"
    return f"""<!DOCTYPE html><html><head>
    <link href='/static/fonts.css' rel='stylesheet'>
    <style>body{{background:#05060a;color:#c8d0d8;font-family:'JetBrains Mono',monospace;padding:2rem;}}
    code{{background:rgba(0,255,157,0.1);padding:0.2rem 0.4rem;border-radius:3px;color:#2de2ff;}}
    h2{{color:#00ff9d;}}</style></head><body>{msg}
    <p style='margin-top:1rem'><a href='/' style='color:#5a6270;font-size:0.85rem;'>← Back</a></p>
    </body></html>"""


# ── Challenge 12: robots.txt ──────────────────────────────────────────────────
@app.route("/robots.txt")
def robots():
    return Response(
        "User-agent: *\nDisallow: /secret-training-vault\nDisallow: /admin-notes.txt\n",
        content_type="text/plain"
    )

@app.route("/secret-training-vault")
def secret_vault():
    return """<!DOCTYPE html><html><head>
    <link href='/static/fonts.css' rel='stylesheet'>
    <style>body{background:#05060a;color:#c8d0d8;font-family:'JetBrains Mono',monospace;padding:2rem;}
    code{background:rgba(0,255,157,0.1);padding:0.2rem 0.4rem;border-radius:3px;color:#2de2ff;}
    h2{color:#00ff9d;}</style></head><body>
    <h2>🔒 Secret Training Vault</h2>
    <p>You found it by reading robots.txt!</p>
    <p>Flag: <code>FLAG{robots_txt_is_not_a_lock}</code></p>
    <p style='margin-top:1rem'><a href='/' style='color:#5a6270;font-size:0.85rem;'>← Back</a></p>
    </body></html>"""


# ── Challenge 13: hidden path ─────────────────────────────────────────────────
@app.route("/backup")
def backup():
    return """<!DOCTYPE html><html><head>
    <link href='/static/fonts.css' rel='stylesheet'>
    <style>body{background:#05060a;color:#c8d0d8;font-family:'JetBrains Mono',monospace;padding:2rem;}
    code{background:rgba(0,255,157,0.1);padding:0.2rem 0.4rem;border-radius:3px;color:#2de2ff;}
    h2{color:#00ff9d;}</style></head><body>
    <h2>📁 Backup Directory</h2>
    <p>You found the backup endpoint! Good instincts.</p>
    <p>Flag: <code>FLAG{hidden_paths_hide_in_plain_sight}</code></p>
    <p style='margin-top:1rem'><a href='/' style='color:#5a6270;font-size:0.85rem;'>← Back</a></p>
    </body></html>"""


# ── Challenge 16: default creds ───────────────────────────────────────────────
@app.route("/default-login", methods=["GET", "POST"])
def default_login():
    msg = ""
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        if u == "admin" and p == "admin":
            msg = f'<p style="color:#00ff9d">✅ Logged in! Flag: <code>FLAG{{change_your_default_creds}}</code></p>'
        else:
            msg = '<p style="color:#ff3860">❌ Invalid credentials. Try common defaults.</p>'
    return f"""<!DOCTYPE html><html><head>
    <link href='/static/fonts.css' rel='stylesheet'>
    <style>body{{background:#05060a;color:#c8d0d8;font-family:'JetBrains Mono',monospace;padding:2rem;max-width:400px;margin:3rem auto;}}
    input{{background:#0d0f18;border:1px solid rgba(0,255,157,0.2);border-radius:4px;padding:0.6rem;color:#c8d0d8;font-family:inherit;width:100%;margin-bottom:0.8rem;}}
    button{{background:rgba(0,255,157,0.1);border:1px solid #00ff9d;border-radius:4px;padding:0.6rem 1.5rem;color:#00ff9d;font-family:inherit;cursor:pointer;}}
    h2{{color:#00ff9d;margin-bottom:1.5rem;}}
    code{{background:rgba(0,255,157,0.1);padding:0.2rem 0.4rem;border-radius:3px;color:#2de2ff;}}</style></head><body>
    <h2>🔐 Admin Login</h2>
    {msg}
    <form method='POST'>
      <input name='username' placeholder='Username'><br>
      <input name='password' type='password' placeholder='Password'><br>
      <button type='submit'>Login</button>
    </form>
    <p style='margin-top:1rem'><a href='/' style='color:#5a6270;font-size:0.85rem;'>← Back</a></p>
    </body></html>"""


# ── Challenge 17: weak token ──────────────────────────────────────────────────
@app.route("/token-challenge")
def token_challenge():
    token = request.args.get("token", "")
    if token:
        try:
            decoded = base64.b64decode(token).decode()
            if decoded == "admin":
                return f"""<!DOCTYPE html><html><head>
                <link href='/static/fonts.css' rel='stylesheet'>
                <style>body{{background:#05060a;color:#c8d0d8;font-family:'JetBrains Mono',monospace;padding:2rem;}}
                code{{background:rgba(0,255,157,0.1);padding:0.2rem 0.4rem;border-radius:3px;color:#2de2ff;}}
                h2{{color:#00ff9d;}}</style></head><body>
                <h2>✅ Admin Access Granted!</h2>
                <p>Flag: <code>FLAG{{weak_tokens_are_predictable}}</code></p>
                <p style='margin-top:1rem'><a href='/' style='color:#5a6270;font-size:0.85rem;'>← Back</a></p>
                </body></html>"""
        except Exception:
            pass
    guest_token = base64.b64encode(b"guest").decode()
    return f"""<!DOCTYPE html><html><head>
    <link href='/static/fonts.css' rel='stylesheet'>
    <style>body{{background:#05060a;color:#c8d0d8;font-family:'JetBrains Mono',monospace;padding:2rem;}}
    code{{background:rgba(0,255,157,0.1);padding:0.2rem 0.4rem;border-radius:3px;color:#2de2ff;}}
    h2{{color:#00ff9d;}}</style></head><body>
    <h2>🎫 Token Authentication</h2>
    <p>Your guest token: <code>{guest_token}</code></p>
    <p>Append it to the URL: <code>?token={guest_token}</code></p>
    <p style='margin-top:0.8rem;color:#5a6270;'>Hint: What if you replaced "guest" with "admin" before encoding?</p>
    <p style='margin-top:1rem'><a href='/' style='color:#5a6270;font-size:0.85rem;'>← Back</a></p>
    </body></html>"""


# ── Challenge 18: command injection ──────────────────────────────────────────
@app.route("/ping-tool", methods=["GET", "POST"])
def ping_tool():
    output = ""
    if request.method == "POST":
        host = request.form.get("host", "")
        # Intentionally vulnerable - no sanitisation
        try:
            result = subprocess.run(
                f"ping -c 1 {host} 2>&1 || true",
                shell=True, capture_output=True, text=True, timeout=5
            )
            output = result.stdout + result.stderr
        except Exception as e:
            output = str(e)
    return f"""<!DOCTYPE html><html><head>
    <link href='/static/fonts.css' rel='stylesheet'>
    <style>body{{background:#05060a;color:#c8d0d8;font-family:'JetBrains Mono',monospace;padding:2rem;max-width:600px;margin:2rem auto;}}
    input{{background:#0d0f18;border:1px solid rgba(0,255,157,0.2);border-radius:4px;padding:0.6rem;color:#c8d0d8;font-family:inherit;width:70%;}}
    button{{background:rgba(0,255,157,0.1);border:1px solid #00ff9d;border-radius:4px;padding:0.6rem 1.2rem;color:#00ff9d;font-family:inherit;cursor:pointer;margin-left:0.5rem;}}
    pre{{background:#0a0c14;border:1px solid rgba(0,255,157,0.15);border-radius:4px;padding:1rem;color:#2de2ff;white-space:pre-wrap;word-break:break-all;margin-top:1rem;font-size:0.85rem;max-height:300px;overflow-y:auto;}}
    h2{{color:#00ff9d;margin-bottom:1.2rem;}}</style></head><body>
    <h2>🏓 Network Ping Tool</h2>
    <form method='POST'>
      <input name='host' placeholder='hostname or IP' value=''>
      <button type='submit'>Ping</button>
    </form>
    {'<pre>' + output + '</pre>' if output else ''}
    <p style='margin-top:1rem'><a href='/' style='color:#5a6270;font-size:0.85rem;'>← Back</a></p>
    </body></html>"""


# ── Challenge 19: SQL injection ───────────────────────────────────────────────
@app.route("/sqli-login", methods=["GET", "POST"])
def sqli_login():
    msg = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        try:
            conn = sqlite3.connect("/tmp/users.db")
            # Intentionally vulnerable query
            query = f"SELECT flag FROM users WHERE username='{username}' AND password='{password}'"
            cur = conn.execute(query)
            row = cur.fetchone()
            conn.close()
            if row:
                msg = f'<p style="color:#00ff9d">✅ Logged in! Flag: <code>{row[0]}</code></p>'
            else:
                msg = '<p style="color:#ff3860">❌ Invalid credentials.</p>'
        except Exception as e:
            msg = f'<p style="color:#ff3860">SQL Error: {e}</p>'
    return f"""<!DOCTYPE html><html><head>
    <link href='/static/fonts.css' rel='stylesheet'>
    <style>body{{background:#05060a;color:#c8d0d8;font-family:'JetBrains Mono',monospace;padding:2rem;max-width:400px;margin:3rem auto;}}
    input{{background:#0d0f18;border:1px solid rgba(0,255,157,0.2);border-radius:4px;padding:0.6rem;color:#c8d0d8;font-family:inherit;width:100%;margin-bottom:0.8rem;}}
    button{{background:rgba(0,255,157,0.1);border:1px solid #00ff9d;border-radius:4px;padding:0.6rem 1.5rem;color:#00ff9d;font-family:inherit;cursor:pointer;}}
    code{{background:rgba(0,255,157,0.1);padding:0.2rem 0.4rem;border-radius:3px;color:#2de2ff;}}
    h2{{color:#00ff9d;margin-bottom:1.5rem;}}</style></head><body>
    <h2>🗄 Member Login</h2>
    {msg}
    <form method='POST'>
      <input name='username' placeholder='Username'><br>
      <input name='password' type='password' placeholder='Password'><br>
      <button type='submit'>Login</button>
    </form>
    <p style='margin-top:1rem'><a href='/' style='color:#5a6270;font-size:0.85rem;'>← Back</a></p>
    </body></html>"""


# ── Challenge 20: final boss chain ────────────────────────────────────────────
@app.route("/final/robots.txt")
def final_robots():
    return Response(
        "User-agent: *\nDisallow: /final/decode-me\n",
        content_type="text/plain"
    )

@app.route("/final/decode-me")
def final_decode():
    # Base64 of "/final/vault?key=banshee"
    encoded = base64.b64encode(b"/final/vault?key=banshee").decode()
    return f"""<!DOCTYPE html><html><head>
    <link href='/static/fonts.css' rel='stylesheet'>
    <style>body{{background:#05060a;color:#c8d0d8;font-family:'JetBrains Mono',monospace;padding:2rem;}}
    code{{background:rgba(0,255,157,0.1);padding:0.2rem 0.4rem;border-radius:3px;color:#2de2ff;}}
    h2{{color:#00ff9d;}}</style></head><body>
    <h2>📡 Encoded Transmission</h2>
    <p>Decode this Base64 string to find your next destination:</p>
    <p><code>{encoded}</code></p>
    <p style='margin-top:1rem'><a href='/' style='color:#5a6270;font-size:0.85rem;'>← Back</a></p>
    </body></html>"""

@app.route("/final/vault")
def final_vault():
    key = request.args.get("key", "")
    if key == "banshee":
        return f"""<!DOCTYPE html><html><head>
        <link href='/static/fonts.css' rel='stylesheet'>
        <style>body{{background:#05060a;color:#c8d0d8;font-family:'JetBrains Mono',monospace;padding:2rem;}}
        code{{background:rgba(0,255,157,0.1);padding:0.2rem 0.4rem;border-radius:3px;color:#2de2ff;}}
        h2{{color:#00ff9d;}}</style></head><body>
        <h2>🏆 FINAL VAULT UNLOCKED</h2>
        <p>You chained robots.txt → Base64 decode → URL parameter!</p>
        <p>Flag: <code>FLAG{{chain_all_the_skills_together}}</code></p>
        <p style='margin-top:1rem'><a href='/' style='color:#5a6270;font-size:0.85rem;'>← Home</a></p>
        </body></html>"""
    return """<!DOCTYPE html><html><head>
    <link href='/static/fonts.css' rel='stylesheet'>
    <style>body{{background:#05060a;color:#c8d0d8;font-family:'JetBrains Mono',monospace;padding:2rem;}}
    h2{{color:#ff3860;}}</style></head><body>
    <h2>🔒 Access Denied</h2><p>Wrong key. Keep working the chain.</p>
    </body></html>"""


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9300, debug=False)
