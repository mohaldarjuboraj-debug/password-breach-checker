"""Check a password against Have I Been Pwned. Only 5 characters of its SHA-1 hash are sent."""
import getpass
import hashlib
import urllib.request


def fetch(prefix):
    request = urllib.request.Request(f"https://api.pwnedpasswords.com/range/{prefix}",
                                     headers={"User-Agent": "student-breach-checker", "Add-Padding": "true"})
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.read().decode()


def breach_count(password, fetcher=fetch):
    digest = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    for line in fetcher(prefix).splitlines():
        found, _, count = line.partition(":")
        if found == suffix:
            return int(count)
    return 0


if __name__ == "__main__":
    count = breach_count(getpass.getpass("Password (hidden): "))
    if count:
        print(f"Found {count:,} times in known breaches. Change it wherever you use it.")
    else:
        print("Not found in this database. That does not guarantee it is strong.")
