import requests
from bs4 import BeautifulSoup
import os

url = "http://localhost:8000/test.html"

xss_payload = "<script>alert('XSS')</script>"
sql_payload = "' OR '1'='1"

response = requests.get(url)
soup = BeautifulSoup(response.text, "lxml")
forms = soup.find_all("form")

report_path = "reports/report.txt"
os.makedirs("reports", exist_ok=True)
os.makedirs("screenshots", exist_ok=True)

with open(report_path, "w") as report:
    report.write(f"Scanning {url}\n")
    report.write(f"Found {len(forms)} forms\n\n")
    
    for i, form in enumerate(forms, 1):
        action = form.get("action")
        method = form.get("method", "get").lower()
        report.write(f"Form {i}: action = {action}, method = {method}\n")
        
        inputs = form.find_all("input")
        data_xss = {}
        data_sql = {}
        for input_tag in inputs:
            name = input_tag.get("name")
            if not name:
                continue
            data_xss[name] = xss_payload
            data_sql[name] = sql_payload
        
        try:
            if method == "post":
                r_xss = requests.post(url, data=data_xss)
                r_sql = requests.post(url, data=data_sql)
            else:
                r_xss = requests.get(url, params=data_xss)
                r_sql = requests.get(url, params=data_sql)
            
            if xss_payload in r_xss.text:
                report.write("  [!] Possible XSS vulnerability detected\n")
            else:
                report.write("  [-] No XSS detected\n")
            
            if "error" in r_sql.text.lower() or "syntax" in r_sql.text.lower():
                report.write("  [!] Possible SQL Injection detected\n")
            else:
                report.write("  [-] No SQLi detected\n")
        except Exception as e:
            report.write(f"  [!] Error testing form: {e}\n")
        
        # Сохраняем HTML формы как "скриншот"
        form_html_path = f"screenshots/form_{i}.html"
        with open(form_html_path, "w") as f:
            f.write(str(form))
        
        report.write(f"  Form HTML saved to {form_html_path}\n\n")

print(f"Scan complete. Report saved to {report_path}")
