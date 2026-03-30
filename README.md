# dns-recon

pulls all DNS records for a domain and shows you everything in one clean view. does A, AAAA, MX, NS, TXT, SOA, CNAME, SRV, and CAA lookups. also checks SPF/DMARC configuration, tests for zone transfer vulnerabilities, and can brute force subdomains.

## what it does

- queries all common DNS record types in one shot
- checks SPF records and tells you if they're configured wrong
- checks DMARC records and flags weak policies
- tests for AXFR zone transfer (a classic misconfiguration that leaks all your DNS records)
- brute forces subdomains with a wordlist
- can save everything to JSON
- uses a custom nameserver if you want (handy for testing)

## install

```
pip3 install dnspython colorama
```

or:

```
pip3 install -r requirements.txt
```

no root needed for this one. DNS queries are just regular network requests.

## usage

basic recon — pull all record types:

```
python3 dns_recon.py example.com
```

run everything (all records + SPF + DMARC + zone transfer test):

```
python3 dns_recon.py example.com --all
```

just check specific record types:

```
python3 dns_recon.py example.com -t A MX TXT
```

check SPF and DMARC config:

```
python3 dns_recon.py example.com --spf --dmarc
```

test for zone transfer vulnerability:

```
python3 dns_recon.py example.com -z
```

brute force subdomains:

```
python3 dns_recon.py example.com -b wordlist.txt
```

use a specific DNS server:

```
python3 dns_recon.py example.com -n 8.8.8.8
```

save results to JSON:

```
python3 dns_recon.py example.com --all -o results.json
```

## example output

```
dns recon: example.com

A records:
  A       93.184.216.34  ttl=3600

AAAA records:
  AAAA    2606:2800:220:1:248:1893:25c8:1946  ttl=3600

MX records:
  MX      mail.example.com (pri:10)  ttl=3600
  MX      mail2.example.com (pri:20)  ttl=3600

NS records:
  NS      a.iana-servers.net.  ttl=86400
  NS      b.iana-servers.net.  ttl=86400

TXT records:
  TXT     "v=spf1 include:_spf.google.com -all"  ttl=3600

SPF analysis:
  TXT     "v=spf1 include:_spf.google.com -all"
         ^ SPF uses hard fail (-all) - good

DMARC analysis:
  TXT     "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"
         ^ DMARC policy is reject - good, unauthorized mail gets rejected

zone transfer (AXFR):
  a.iana-servers.net. — not vulnerable (transfer refused)
  b.iana-servers.net. — not vulnerable (transfer refused)
```

## subdomain wordlists

for brute forcing, you can use:
- your own custom wordlist (one subdomain per line)
- `SecLists` has great DNS wordlists: https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS
- seclists is usually already on parrot at `/usr/share/seclists/`

a good starting point:

```
python3 dns_recon.py example.com -b /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt
```

## all options

```
domain              domain to look up (required)
-t, --types         specific record types to query (default: all)
-n, --nameserver    use a specific DNS server
-z, --zone-transfer try AXFR zone transfer
-b, --bruteforce    brute force subdomains with a wordlist file
--spf               check SPF configuration
--dmarc             check DMARC configuration
--all               run everything
-o, --output        save results to JSON file
```

## notes

- this is for recon on domains you own or have authorization to test
- zone transfer tests are a single AXFR request per nameserver — completely non-destructive
- subdomain brute forcing makes a DNS query per word, so large wordlists take a while. 5000 entries takes about a minute
- the free dns queries go through whatever resolver your system is configured to use unless you specify one with -n
