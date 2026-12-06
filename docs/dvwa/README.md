# Testing apisec-dast against DVWA

DVWA is a classic PHP web app, not a REST API, so this is a check that the scanner
works on a target other than crAPI - not a replacement for a web scanner.

## 1. Start DVWA
```bash
mkdir -p ~/dvwa && cd ~/dvwa
cp <path-to-apisec-dast>/docs/dvwa/docker-compose.yml .
docker compose up -d
docker compose ps          # dvwa and dvwa_db should be "running"
```
Open http://localhost:4280 -> **Create / Reset Database** -> log in with `admin` / `password`.

## 2. Let the apisec backend reach it
```bash
docker network ls | grep apisec_net            # e.g. apisec-dast_apisec_net
docker network connect <that-network-name> dvwa
docker exec apisec_backend python -c "import urllib.request as u; print(u.urlopen('http://dvwa:80/login.php').status)"   # expect 200
```
Repeat the `network connect` if you ever remove and recreate the apisec network.

## 3. Create the target in apisec
* Targets -> add: name `DVWA`, Base URL `http://dvwa:80`
* Auth type `cookie_static`, cookie name `PHPSESSID`, cookie value = the PHPSESSID from your
  logged-in browser (F12 -> Application/Storage -> Cookies -> http://localhost:4280).
  Do not click *Logout* in DVWA, and copy a new value if you reset the database.
* Import API definition -> OpenAPI -> upload `docs/dvwa/dvwa-openapi.json` (13 GET endpoints).

## 4. Scan
Scans -> target DVWA, mode `regular`, then `deep`.

## What to expect
The scanner has modules for injection, security misconfiguration, authentication, rate limiting, etc.
It has **no** XSS, file-inclusion, CSRF or file-upload checks, and the importer only reads JSON
request bodies, so DVWA's form-encoded POST pages (command injection, upload) are not covered.
Likely results: SQL injection on `/vulnerabilities/sqli/` and `/vulnerabilities/brute/`, plus
security-header / banner findings. Missing XSS/LFI findings are a scope limit, not a bug.
