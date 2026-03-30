#!/usr/bin/env python3

import argparse
import sys
import os
import json

try:
    import dns.resolver
    import dns.zone
    import dns.query
    import dns.reversename
    import dns.exception
except ImportError:
    print("you need dnspython installed. run: pip3 install dnspython")
    sys.exit(1)

try:
    from colorama import Fore, Style, init
    init()
except ImportError:
    class Fore:
        RED = GREEN = YELLOW = CYAN = WHITE = MAGENTA = RESET = ''
    class Style:
        BRIGHT = RESET_ALL = ''


RECORD_TYPES = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'SOA', 'CNAME', 'SRV', 'CAA', 'PTR']


def query_records(domain, record_type, nameserver=None):
    """query DNS records of a specific type"""
    resolver = dns.resolver.Resolver()
    if nameserver:
        resolver.nameservers = [nameserver]

    resolver.timeout = 5
    resolver.lifetime = 10

    try:
        answers = resolver.resolve(domain, record_type)
        results = []
        for rdata in answers:
            result = {
                'type': record_type,
                'value': str(rdata),
                'ttl': answers.ttl
            }

            # pull out extra info for certain record types
            if record_type == 'MX':
                result['priority'] = rdata.preference
                result['value'] = str(rdata.exchange)
            elif record_type == 'SOA':
                result['value'] = f"ns={rdata.mname} email={rdata.rname} serial={rdata.serial}"
            elif record_type == 'SRV':
                result['value'] = f"{rdata.target}:{rdata.port} (priority={rdata.priority}, weight={rdata.weight})"
            elif record_type == 'CAA':
                result['value'] = f"{rdata.flags} {rdata.tag} {rdata.value}"

            results.append(result)
        return results
    except dns.resolver.NoAnswer:
        return []
    except dns.resolver.NXDOMAIN:
        return [{'type': record_type, 'value': 'NXDOMAIN - domain does not exist', 'ttl': 0}]
    except dns.resolver.NoNameservers:
        return [{'type': record_type, 'value': 'no nameservers available', 'ttl': 0}]
    except dns.exception.Timeout:
        return [{'type': record_type, 'value': 'query timed out', 'ttl': 0}]
    except Exception as e:
        return [{'type': record_type, 'value': f'error: {e}', 'ttl': 0}]


def check_spf(domain, nameserver=None):
    """check SPF records specifically"""
    txt_records = query_records(domain, 'TXT', nameserver)
    spf = []
    for r in txt_records:
        if 'v=spf1' in r['value'].lower():
            spf.append(r)
            # basic SPF analysis
            val = r['value']
            if '+all' in val:
                r['warning'] = 'SPF allows all senders (+all) - this is basically useless'
            elif '~all' in val:
                r['note'] = 'SPF uses soft fail (~all) - emails from unauthorized senders might still get through'
            elif '-all' in val:
                r['note'] = 'SPF uses hard fail (-all) - good'
            elif '?all' in val:
                r['warning'] = 'SPF uses neutral (?all) - not enforcing anything'
    return spf


def check_dmarc(domain, nameserver=None):
    """check DMARC records"""
    dmarc_domain = f'_dmarc.{domain}'
    records = query_records(dmarc_domain, 'TXT', nameserver)
    dmarc = []
    for r in records:
        if 'v=dmarc1' in r['value'].lower():
            dmarc.append(r)
            val = r['value'].lower()
            if 'p=none' in val:
                r['warning'] = 'DMARC policy is none - not enforcing anything'
            elif 'p=quarantine' in val:
                r['note'] = 'DMARC policy is quarantine - suspicious mail goes to spam'
            elif 'p=reject' in val:
                r['note'] = 'DMARC policy is reject - good, unauthorized mail gets rejected'
    return dmarc


def check_zone_transfer(domain, nameserver=None):
    """try an AXFR zone transfer (this is a known misconfiguration)"""
    ns_records = query_records(domain, 'NS', nameserver)
    results = []

    for ns in ns_records:
        ns_host = ns['value'].rstrip('.')
        try:
            zone = dns.zone.from_xfr(dns.query.xfr(ns_host, domain, lifetime=10))
            names = zone.nodes.keys()
            results.append({
                'nameserver': ns_host,
                'vulnerable': True,
                'records_found': len(names),
                'names': [str(n) for n in sorted(names)][:50]  # cap at 50 to not flood output
            })
        except dns.exception.FormError:
            results.append({'nameserver': ns_host, 'vulnerable': False, 'reason': 'transfer refused'})
        except dns.query.TransferError:
            results.append({'nameserver': ns_host, 'vulnerable': False, 'reason': 'transfer error'})
        except Exception as e:
            results.append({'nameserver': ns_host, 'vulnerable': False, 'reason': str(e)})

    return results


def bruteforce_subdomains(domain, wordlist, nameserver=None):
    """try to find subdomains using a wordlist"""
    found = []
    resolver = dns.resolver.Resolver()
    if nameserver:
        resolver.nameservers = [nameserver]
    resolver.timeout = 2
    resolver.lifetime = 3

    if not os.path.exists(wordlist):
        print(f"{Fore.RED}wordlist not found: {wordlist}{Style.RESET_ALL}")
        return found

    with open(wordlist, 'r') as f:
        words = [line.strip() for line in f if line.strip() and not line.startswith('#')]

    total = len(words)
    print(f"trying {total} subdomains...")

    for i, word in enumerate(words):
        subdomain = f"{word}.{domain}"
        try:
            answers = resolver.resolve(subdomain, 'A')
            ips = [str(r) for r in answers]
            found.append({'subdomain': subdomain, 'ips': ips})
            print(f"  {Fore.GREEN}found: {subdomain} -> {', '.join(ips)}{Style.RESET_ALL}")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout, dns.resolver.NoNameservers):
            pass
        except Exception:
            pass

        # progress every 100 words
        if (i + 1) % 100 == 0:
            print(f"  [{i+1}/{total}]...", end='\r')

    return found


def print_records(records, label=""):
    """print DNS records in a clean table"""
    if not records:
        print(f"  {Fore.YELLOW}none found{Style.RESET_ALL}")
        return

    for r in records:
        type_color = {
            'A': Fore.GREEN, 'AAAA': Fore.GREEN,
            'MX': Fore.CYAN, 'NS': Fore.MAGENTA,
            'TXT': Fore.YELLOW, 'SOA': Fore.WHITE,
            'CNAME': Fore.GREEN, 'SRV': Fore.CYAN,
            'CAA': Fore.YELLOW, 'PTR': Fore.GREEN,
        }.get(r['type'], '')

        priority = f" (pri:{r['priority']})" if 'priority' in r else ""
        ttl = f"  ttl={r['ttl']}" if r['ttl'] else ""

        print(f"  {type_color}{r['type']:<6}{Style.RESET_ALL}  {r['value']}{priority}{ttl}")

        if 'warning' in r:
            print(f"         {Fore.RED}^ {r['warning']}{Style.RESET_ALL}")
        elif 'note' in r:
            print(f"         {Fore.CYAN}^ {r['note']}{Style.RESET_ALL}")


def main():
    parser = argparse.ArgumentParser(
        description="pull DNS records for a domain. shows A, MX, NS, TXT, SOA, and more."
    )
    parser.add_argument('domain', help='domain to look up')
    parser.add_argument('-t', '--types', nargs='+', default=None,
                       help='specific record types to query (default: all common types)')
    parser.add_argument('-n', '--nameserver', help='use a specific DNS server (e.g. 8.8.8.8)')
    parser.add_argument('-z', '--zone-transfer', action='store_true', help='try AXFR zone transfer')
    parser.add_argument('-b', '--bruteforce', help='brute force subdomains using a wordlist file')
    parser.add_argument('--spf', action='store_true', help='check SPF configuration')
    parser.add_argument('--dmarc', action='store_true', help='check DMARC configuration')
    parser.add_argument('--all', action='store_true', help='run everything (all records, SPF, DMARC, zone transfer)')
    parser.add_argument('-o', '--output', help='save results to JSON file')

    args = parser.parse_args()
    domain = args.domain.strip().rstrip('.')

    print(f"\n{Fore.CYAN}{Style.BRIGHT}dns recon: {domain}{Style.RESET_ALL}\n")

    all_results = {}
    types_to_check = args.types if args.types else RECORD_TYPES

    # standard record queries
    for rtype in types_to_check:
        rtype = rtype.upper()
        print(f"{Style.BRIGHT}{rtype} records:{Style.RESET_ALL}")
        records = query_records(domain, rtype, args.nameserver)
        print_records(records)
        all_results[rtype] = records
        print()

    # SPF check
    if args.spf or args.all:
        print(f"{Style.BRIGHT}SPF analysis:{Style.RESET_ALL}")
        spf = check_spf(domain, args.nameserver)
        if spf:
            print_records(spf)
        else:
            print(f"  {Fore.RED}no SPF record found - anyone can spoof emails from this domain{Style.RESET_ALL}")
        all_results['SPF'] = spf
        print()

    # DMARC check
    if args.dmarc or args.all:
        print(f"{Style.BRIGHT}DMARC analysis:{Style.RESET_ALL}")
        dmarc = check_dmarc(domain, args.nameserver)
        if dmarc:
            print_records(dmarc)
        else:
            print(f"  {Fore.RED}no DMARC record found{Style.RESET_ALL}")
        all_results['DMARC'] = dmarc
        print()

    # zone transfer
    if args.zone_transfer or args.all:
        print(f"{Style.BRIGHT}zone transfer (AXFR):{Style.RESET_ALL}")
        zt_results = check_zone_transfer(domain, args.nameserver)
        for r in zt_results:
            if r['vulnerable']:
                print(f"  {Fore.RED}VULNERABLE: {r['nameserver']} — {r['records_found']} records exposed{Style.RESET_ALL}")
                if r.get('names'):
                    for name in r['names'][:20]:
                        print(f"    {name}.{domain}")
                    if len(r['names']) > 20:
                        print(f"    ...and {len(r['names']) - 20} more")
            else:
                print(f"  {Fore.GREEN}{r['nameserver']} — not vulnerable ({r.get('reason', 'refused')}){Style.RESET_ALL}")
        all_results['zone_transfer'] = zt_results
        print()

    # subdomain bruteforce
    if args.bruteforce:
        print(f"{Style.BRIGHT}subdomain bruteforce:{Style.RESET_ALL}")
        found = bruteforce_subdomains(domain, args.bruteforce, args.nameserver)
        if found:
            print(f"\n  found {len(found)} subdomains total")
        else:
            print(f"  {Fore.YELLOW}no subdomains found with that wordlist{Style.RESET_ALL}")
        all_results['subdomains'] = found
        print()

    # save to file
    if args.output:
        # make results JSON serializable
        output = {'domain': domain, 'results': {}}
        for key, val in all_results.items():
            if isinstance(val, list):
                output['results'][key] = val
            else:
                output['results'][key] = str(val)

        with open(args.output, 'w') as f:
            json.dump(output, f, indent=2, default=str)
        print(f"{Fore.GREEN}results saved to {args.output}{Style.RESET_ALL}\n")


if __name__ == '__main__':
    main()
