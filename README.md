# We-Don_t-Know
This is the Repo containing the codebases, resources for the Unique BTech Cybersecurity Project 
1. whatweb --log-json whatweb.json <example.com> \
(It finds details like http response status, server origin, frontend techstack like version of html, js, bootstrap, etc and logs it in json format to file 'whatweb.json'.)

2. theHarvester -d <example.com> -b bing,crtsh,certspotter -l 300 -f harvester_output \
(-d: domain name; -b: use the services of  search engine bing &  certificate logs like crtsh,certspotter; -l 300: defines to enumurate at max 300 subdomains and ips.)

3. gobuster dns -d <example.com> -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt  -t 50 --wildcard | grep "Found:" | awk '{ print $2 }' > output_file.txt \
(-d: domain name ; -w accepts a wordlist derived from seclists containing common dns domains, top 20000 domains are considered to be searched from the dns server; -t 50: ensures to concurrently run 50 threads; --wildcard: ensures to remove any false positive domain found from dns table against the url .)

4. nmap -p $(cat uports.txt | tr ‘\n’ ‘,’) -sU -sV -O --max-retries 3 -iL targets.txt -oX nmap1.xml \
(-p -sU -sV: runs udp based port search along with version detection of the protocol's provided services on the ports defined for -p; -O: OS Detection enabled; targets.txt consists of enumerated subdomains from the above scans; -oX: for writing output in xml format to file nmap1.xml )

5. nmap -p $(cat tports.txt | tr ‘\n’ ‘,’) -sT-sV -O --max-retries 3 -iL targets.txt -oX nmap2.xml \
(-p -sT -sV: runs tcp based port search along with version detection of the protocol's provided services on the ports defined for -p; -O: OS Detection enabled; targets.txt consists of enumerated subdomains from the above scans; -oX: for writing output in xml format to file nmap2.xml )


6. nmap -sO --max-retries 3 -iL targets.txt -oX nmap3.xml \
(-sO: does ip protocol scan to check for which ip protocols are supported on the target url. It searches for ip protocols like tcp, udp, icmp, etc)

7. nmap --script ssh-auth-methods -p 22 --max-retries 3 -iL targets.txt -oX nmap4.xml \
(ssh-auth-methods: This is an NSE’s script that connects to an SSH server and reports the authentication methods it supports, such as publickey, password, keyboard-interactive, etc.)

8. nmap --script ssl-enum-ciphers -p 443 --max-retries 3 -iL targets.txt -oX nmap5.xml \
(ssl-enum-ciphers: It finds for SSL/TLS cipher suite available for communication on a website)

9. nmap --script http-enum -p 80 --max-retries 3 -iL targets.txt -oX nmap6.xml \
(http-enum: This script attempts to enumerate various resources on a web server, such as CGI scripts, robots.txt, hidden files, and common directory paths.)

10. nmap --script vulners --max-retries 3 -iL targets.txt -oX nmap7.xml \
(vulners: This is a powerful script that queries the Vulners.com API to check if the detected services (identified by their name and version) have any known vulnerabilities and provides links to the relevant CVEs.)

11. nmap --script vuln --max-retries 3 -iL targets.txt -oX nmap8.xml \
(vuln: This is a category of scripts that check for known vulnerabilities in various services.)

12. wapiti -u <http://example.com> -m all,-blindsql,-exec,-wapp,-brute_login_form,-xxe,-buster,-file,-backup -d 3 --no-bugreport -f json -o wapiti.json \
(-u: takes web url; -m all: tries to take all the inbuilt modules to test against the url; -blindsql,-exec,-wapp,-brute_login_form,-xxe,-buster,-file,-backup: instruct wapiti to exclude these modules from list of -m all; -d: defines the depth upto which to scan the url and its subdomains; --no-bugreport: ensures no unnecessary bugs are reported during the scan execution.)

13. wapiti -u <http://example.com> -m all,-blindsql,-wapp,-brute_login_form,-xxe,-buster,-file,-exec -d 5 --no-bugreport -f json -o wapiti.json \
(-u: takes web url; -m all: tries to take all the inbuilt modules to test against the url; -blindsql,-wapp,-brute_login_form,-xxe,-buster,-file,-exec: instruct wapiti to exclude these modules from list of -m all; -d: defines the depth upto which to scan the url and its subdomains; --no-bugreport: ensures no unnecessary bugs are reported during the scan execution.)

14. skipfish -d 3 -c 8 -x 4 -r 10000 -f 5 -t 15 -i 7 -Z -O -U -Q -k 0:5:0 -W dummy.txt -S </initial_path>/minimal.wl -o skipfish <http://example.com> \
(-d 3: Sets the maximum crawling depth to 3; -c 8: Sets the number of concurrent connections to 8; -x 4: Sets the maximum number of links to check per directory to 4;-r 100000: Sets the maximum total requests to 100,000;-f 5: Sets the maximum number of forms to check per page to 5; -t 15: Sets the maximum number of links to follow per page to 15; -i 7: Sets the idle timeout to 7 seconds;-Z: Prevents skipping forms that have no text fields; -O: Disables on-the-fly compression; -U: Specifies that no HTTP authentication will be used; -Q: Suppresses progress updates; -k 0:5:0: Sets connection timeout to 5minutes ; -W dummy.txt: Specifies dummy.txt as a wordlist for parameter fuzzing; -S ...: Specifies additional wordlists for URI path and file extension fuzzing; -o skipfish: Sets skipfish as the output directory for the report; <http://example.com>: The target URL for the scan.)

15. skipfish -d 5 -c 16 -x 8 -r 100000 -f 5 -t 15 -i 7 -Z -O -U -Q -k 0:15:0 - W dummy.txt -S </initial_path>/complete.wl -S </initial_path>/extensions-only.wl -o skipfish <http://example.com> \
(-d 5: Sets the maximum crawling depth to 5; -c 16: Sets the number of concurrent connections to 16; -x 8: Sets the maximum number of links to check per directory to 8;-r 100000: Sets the maximum total requests to 100,000;-f 5: Sets the maximum number of forms to check per page to 5; -t 15: Sets the maximum number of links to follow per page to 15; -i 7: Sets the idle timeout to 7 seconds;-Z: Prevents skipping forms that have no text fields; -O: Disables on-the-fly compression; -U: Specifies that no HTTP authentication will be used; -Q: Suppresses progress updates; -k 0:15:0: Sets connection timeout to 15minutes; -W dummy.txt: Specifies dummy.txt as a wordlist for parameter fuzzing; -S ...: Specifies additional wordlists for URI path and file extension fuzzing; -o skipfish: Sets skipfish as the output directory for the report; <http://example.com>: The target URL for the scan.)
