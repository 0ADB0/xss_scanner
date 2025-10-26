import requests
from bs4 import BeautifulSoup
import sys
from urllib.parse import urljoin

# Use a session object to persist cookies 
s = requests.Session()
s.headers["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"

def get_all_forms(url):
    """
    Finds and extracts all <form> elements from a given URL.
    """
    try:
        res = s.get(url, timeout=5)
        res.raise_for_status()
    except requests.RequestException as e:
        print(f"[ERROR] Failed to fetch URL: {url} ({e})")
        return []
        
    soup = BeautifulSoup(res.content, "lxml")
    return soup.find_all("form")

def get_form_details(form):
    """
    Extracts action, method, and input fields from a form.
    """
    details = {}
    details["action"] = form.attrs.get("action", "").lower()
    details["method"] = form.attrs.get("method", "get").lower()
    
    inputs = []
    for input_tag in form.find_all("input"):
        input_type = input_tag.attrs.get("type", "text")
        input_name = input_tag.attrs.get("name")
        inputs.append({"type": input_type, "name": input_name})
        
    details["inputs"] = inputs
    return details

def submit_form(form_details, url, payload):
    """
    Submits a form with the given XSS payload.
    Returns the server's response (HTML).
    """
    try:
        # Build the full target URL
        target_url = urljoin(url, form_details["action"])
        
        # Data  dictionary
        data = {}
        
        for input_tag in form_details["inputs"]:
            # Inject our payload into 'text' and 'search' fields
            if input_tag["type"] == "text" or input_tag["type"] == "search":
                data[input_tag["name"]] = payload
        
        # Submit the form (POST or GET)
        if form_details["method"] == "post":
            response = s.post(target_url, data=data, timeout=5)
        else:
            response = s.get(target_url, params=data, timeout=5)
            
        return response.text
        
    except requests.RequestException as e:
        print(f"  [ERROR] Submitting form to {target_url} failed: {e}")
        return None

def scan_xss(url):
    """
    Main XSS scanning function.
    """
    print(f"[+] Scanning {url} for XSS vulnerabilities...")
    
    # Define our simple XSS payload
    # This is a non-malicious string that is easy to find.
    xss_payload = "<script>M5_TEST</script>"
    
    # Find all forms on the page
    forms = get_all_forms(url)
    print(f"[INFO] Found {len(forms)} form(s) to test.")
    
    vulnerable_forms = 0
    
    # 3. Test each form
    for form in forms:
        form_details = get_form_details(form)
        
        # Submit the form with our payload
        response_html = submit_form(form_details, url, xss_payload)
        
        if response_html is None:
            continue # Skip this form if submission failed
            
        # Check for reflection (THE CRITICAL CHECK)
        # If our *exact* payload string is found in the response HTML,
        # it means the server did NOT sanitize it, and it is VULNERABLE.
        if xss_payload in response_html:
            print(termcolor.colored(f"[!!!] XSS VULNERABILITY DETECTED [!!!]", 'red'))
            print(f"  Form Action: {form_details['action']}")
            print(f"  Payload: {xss_payload}")
            vulnerable_forms += 1
        else:
            print(f"  [-] Form (Action: {form_details['action']}) appears secure.")

    # (Note: A professional tool would also scan all <a> links,
    # but testing forms is the core of XSS scanning)
            
    if vulnerable_forms == 0:
        print(f"\n[SUCCESS] No XSS vulnerabilities found in the forms on this page.")
    else:
        print(f"\n[SUMMARY] Found {vulnerable_forms} vulnerable form(s).")


# --- Main Program Execution ---
if __name__ == "__main__":
    
    try:
        import termcolor
    except ImportError:
        print("[INFO] 'termcolor' not found. Installing...")
        import os
        os.system(f"{sys.executable} -m pip install termcolor")
        try:
            import termcolor
        except ImportError:
            print("[ERROR] Failed to install 'termcolor'. Please use: pip install termcolor")
            sys.exit(1)

    print("--- Simple XSS Scanner (Reflected) ---")
    
    try:
        # 'testphp.vulnweb.com' is our legal test target again.
        # Its 'search.php' is vulnerable to XSS.
        target_site = input("Enter the target URL (default: http://testphp.vulnweb.com/search.php): ").strip()
        if not target_site:
            target_site = "http://testphp.vulnweb.com/search.php"
            
        scan_xss(target_site)
            
    except KeyboardInterrupt:
        print("\n[!] User interrupted the scan. Exiting.")
    
    print("\n--- Scan Finished ---")