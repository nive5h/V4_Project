import urllib.request, urllib.error

urls = [
    'http://127.0.0.1:5000/api/logs',
    'http://127.0.0.1:5000/api/alerts',
    'http://127.0.0.1:5000/api/mitigations',
    'http://127.0.0.1:5000/api/recommendations',
]

for u in urls:
    try:
        with urllib.request.urlopen(u, timeout=5) as resp:
            print(f"{u} -> {resp.status}")
    except urllib.error.HTTPError as e:
        print(f"{u} -> HTTPError: {e.code}")
    except Exception as e:
        print(f"{u} -> ERROR: {e}")
