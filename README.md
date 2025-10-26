## Description

This tool is a Python script that scans a web page for "Reflected Cross-Site Scripting" (XSS) vulnerabilities. XSS is one of the most common and critical web vulnerabilities (part of the OWASP Top 10).

This script functions as the "twin" to the SQLi Scanner (Project 8). Instead of an SQL payload, it injects a simple HTML `<script>` tag into all discoverable forms on a page. It then analyzes the server's HTML response to see if that payload was "reflected" back to the user without being properly sanitized (filtered).

This demonstrates the core logic of an XSS vulnerability scanner.

## Features

* **Session Management:** Uses a `requests.Session` with a "Chrome" `User-Agent` to manage cookies and appear as a legitimate browser.
* **Form Discovery:** Uses `BeautifulSoup` to find all `<form>` elements on the target page.
* **Payload Injection:** Injects a non-malicious, unique payload (`<script>M5_TEST</script>`) into `text` and `search` input fields.
* **Reflection Check:** The core of the tool. It reads the raw HTML response from the server and checks for the *exact string* of the payload. If the payload is found, the server failed to sanitize the input, indicating a high probability of an XSS vulnerability.
* **Color-Coded Output:** Uses `termcolor` to highlight successful detections in `red`.

## How to Use

1.  **Prerequisites:** This tool requires several libraries.
    ```bash
    pip install requests beautifulsoup4 lxml termcolor
    ```

2.  **Run the Script:**
    ```bash
    python xss_scanner.py
    ```

3.  **Enter a Target:** You can press `Enter` to use the default, legally vulnerable target (`http://testphp.vulnweb.com/search.php`), or provide your own URL.

## Example Usage and Output

*(Testing against the intentionally vulnerable `testphp.vulnweb.com/search.php`)*
--- Simple XSS Scanner (Reflected) --- Enter the target URL (default: http://testphp.vulnweb.com/search.php): [+] Scanning http://testphp.vulnweb.com/search.php for XSS vulnerabilities... [INFO] Found 1 form(s) to test. [!!!] XSS VULNERABILITY DETECTED [!!!] Form Action: Payload: <script>M5_TEST</script>

[SUMMARY] Found 1 vulnerable form(s).

--- Scan Finished ---


## Disclaimer

⚠️ **FOR EDUCATIONAL AND AUTHORIZED USE ONLY.** ⚠️

This tool is a proof-of-concept. It should **NEVER** be used on any website or system without explicit, written permission from the owner. Unauthorized scanning is illegal and unethical.

The default target `http://testphp.vulnweb.com` is a well-known, intentionally vulnerable website provided for the sole purpose of testing security tools.