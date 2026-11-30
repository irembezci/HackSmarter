# Hunter – Hack Smarter Labs

## Recon

I started with a port scan to identify the services running on the target machine.

```bash
rustscan -b 500 -a 10.0.28.245 -- -sC -sV -Pn
```

The scan identified the open ports and services running on the target. The web service on port 80 became the primary focus for further enumeration.

```
RustScan: Exploring the digital landscape, one IP at a time.

[~] The config file is expected to be at "/root/.rustscan.toml"
[~] File limit higher than batch size. Can increase speed by increasing batch size '-b 924'.
Open 10.0.28.245:22
Open 10.0.28.245:80
[~] Starting Script(s)
[>] Running script "nmap -vvv -p {{port}} -{{ipversion}} {{ip}} -sC -sV -Pn" on ip 10.0.28.245


PORT   STATE SERVICE REASON         VERSION
22/tcp open  ssh     syn-ack ttl 62 OpenSSH 8.9p1 Ubuntu 3ubuntu0.13 (Ubuntu Linux; protocol 2.0)
| ssh-hostkey: 
|   256 bd:d8:1f:5e:67:8d:d8:41:86:ae:be:c5:aa:80:b9:ff (ECDSA)
| ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBLi26AgV+ViQzAunW5ISxOCJllj1Oz+MZQue1shnMIwwR1AXva6sTkrCMrLohfLJgAyBmGvDS2FXDAqa+vdPBFI=
|   256 c0:c4:77:5d:07:7f:63:66:1c:16:8a:6b:05:de:0f:f2 (ED25519)
|_ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIrjyBudAOx9or4PIozF197wUY/httg9NqNLsqD+RIRU
80/tcp open  http    syn-ack ttl 62 Werkzeug httpd 3.1.4 (Python 3.10.12)
| http-methods: 
|_  Supported Methods: HEAD GET OPTIONS
|_http-server-header: Werkzeug/3.1.4 Python/3.10.12
|_http-title: HackSmarter Portal - Login
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel
```

I then used Feroxbuster to enumerate directories and discover accessible web paths.

```bash
feroxbuster -w /usr/share/wordlists/seclists/Discovery/Web-Content/directory-list-lowercase-2.3-medium.txt -u http://10.0.28.245
```

The enumeration revealed `/login` and `/reset`, which became the next areas to investigate.

<img width="992" height="463" alt="  " src="https://github.com/user-attachments/assets/bbcb53a8-1df9-44ff-b7a6-25118e027273" />


## Login Page Analysis

I navigated to the login page and tested it using arbitrary credentials to observe how the application handled unsuccessful login attempts. I also intercepted the login request using Burp Suite to inspect the request structure and identify the parameters used by the application.

The responses did not provide an obvious indication of whether a submitted username was valid. I therefore moved on to investigate the password reset functionality.
<img width="788" height="355" alt="Screenshot 2026-12-01 at 12 40 20 AM" src="https://github.com/user-attachments/assets/b498fc63-c399-411a-af81-37252e503e1c" />


## Password Reset Analysis

The password reset page appeared to provide another potential way to enumerate usernames.

<img width="996" height="482" alt="Screenshot 2026-12-01 at 12 45 50 AM" src="https://github.com/user-attachments/assets/80b46c4f-f6a8-434e-8042-4120c0a673a0" />

I intercepted the reset request in Burp Suite to inspect how the username was submitted. Initially, testing different usernames did not reveal an obvious difference in the responses. I continued investigating the endpoint using FFUF.

## Username Enumeration

### Testing the Login Endpoint

I first used FFUF to test the login endpoint against the provided username wordlist.

```bash
ffuf -w usernames.txt -u http://10.0.28.245/login -X POST -H 'Content-Type: application/x-www-form-urlencoded' -d 'username=FUZZ&password=asdf' -fw 453
```

The `-fw 453` filter excluded responses containing 453 words, helping remove responses consistent with the baseline behavior.

<img width="996" height="466" alt="Screenshot 2026-12-01 at 12 59 01 AM" src="https://github.com/user-attachments/assets/83a00d78-2796-4cf3-9258-b8b1a2116785" />

This approach did not produce a useful distinction between usernames, so I continued testing the password reset endpoint.

### Testing the Password Reset Endpoint

I applied FFUF to the password reset functionality using the same username wordlist.

```bash
ffuf -w usernames.txt -u http://10.0.28.245/reset -X POST -H 'Content-Type: application/x-www-form-urlencoded' -d 'username=FUZZ' -fw 468
```

The `-fw 468` filter removed responses with the baseline word count. However, response size alone did not provide a reliable indication of a valid username.

<img width="995" height="696" alt="Screenshot 2026-12-01 at 12 46 19 AM" src="https://github.com/user-attachments/assets/689bb587-658e-42ed-85fc-d5f249de443a" />

### Investigating Response Time Differences

Since the response content did not reveal a clear distinction, I examined the response times instead.

Password reset requests for valid accounts may trigger additional backend operations, such as generating a reset token or preparing a reset workflow. These operations can introduce measurable timing differences.

I ran FFUF again without the word-count filter to observe the response times across the username list.

```bash
ffuf -w usernames.txt -u http://10.0.28.245/reset -X POST -H 'Content-Type: application/x-www-form-urlencoded' -d 'username=FUZZ'
```

<img width="996" height="482" alt="FFUF response time analysis" src="https://github.com/user-attachments/assets/2bc62629-5a0d-41f1-8672-8dc99f55c99d" />

The results showed a noticeable response-time difference for one of the requests, suggesting that the corresponding username might be valid.

### Filtering Slow Responses

To isolate the slower responses, I applied FFUF's time filter:

```bash
ffuf -w usernames.txt -u http://10.0.28.245/reset -X POST -H 'Content-Type: application/x-www-form-urlencoded' -d 'username=FUZZ' -ft '<500'
```

This filter excluded responses with a response time below 500 milliseconds, making the slower responses easier to identify.

<img width="996" height="482" alt="Filtered FFUF timing results" src="https://github.com/user-attachments/assets/3ec1da46-4691-495c-9eca-9bd6dfce7f10" />

The filtered results helped identify the valid username through the timing discrepancy, allowing me to complete the challenge.

## Conclusion

In this lab, I used reconnaissance, web directory enumeration, Burp Suite and FFUF to investigate username enumeration vulnerabilities. Although the login and password reset endpoints did not initially reveal useful information through response content, analyzing response times exposed a behavioral difference that helped identify a valid username.

### Key Takeaways

- Username enumeration can occur even when response messages appear identical.
- Response size filtering alone may not be sufficient for identifying valid accounts.
- Response timing can expose differences in backend processing.
- FFUF can be used to identify timing-based behavior through response time filtering.

### Remediation

- Ensure login and password reset responses are consistent for valid and invalid usernames.
- Avoid account-specific processing differences that introduce measurable timing discrepancies.
- Implement rate limiting on authentication and password reset endpoints.
- Monitor repeated username enumeration attempts.
- Reduce observable timing differences between valid and invalid account requests.
