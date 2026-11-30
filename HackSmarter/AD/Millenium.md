
# Millennium AD Security Assessment

## Objective

Millennium Corp recently underwent a penetration test that revealed significant exposure through SMB- and LDAP-based attack paths. Following the assessment, the organization implemented host-based firewall restrictions and hardened traditional network services across the environment, believing these measures would sufficiently mitigate the previously identified risks.

The follow-up assessment was conducted under an assumed-breach scenario, with access to the internal network and a low-privileged domain account. The objective was to determine whether the implemented restrictions effectively prevented further enumeration, privilege escalation, and domain compromise.

The assessment focused on identifying alternative attack surfaces, enumerating the environment under constrained network conditions, and investigating attack paths that did not rely on conventional SMB- and LDAP-based workflows.

The objective was to demonstrate the security impact of the identified misconfigurations and, where successful, establish privileged access to the domain and validate the extent of the compromise.

### Initial Access

| Credential | Value |
|---|---|
| Username | `tester` |
| Password | `Pencil Tester` |

---

## 1. Enumeration

### Initial Scan

We began by scanning the target to identify open ports and services and to determine the nature of the environment.

```bash
rustscan -b 500 -a 10.1.136.17 -- -sC -sV -Pn
```

The scan revealed several services associated with a Windows Active Directory environment, including DNS, Kerberos, RPC, Global Catalog LDAP, WinRM, and Active Directory Web Services (ADWS).

| Port | Service | Relevance |
|---|---|---|
| 53/tcp | DNS | Domain name resolution |
| 88/tcp | Kerberos | Domain authentication |
| 135/tcp | RPC | Windows RPC infrastructure |
| 139/tcp | NetBIOS | Legacy network communication |
| 464/tcp | kpasswd | Kerberos password-change service |
| 593/tcp | RPC over HTTP | RPC communication over HTTP |
| 3268/tcp | Global Catalog LDAP | Forest-wide directory searches |
| 3269/tcp | Global Catalog LDAPS | Encrypted Global Catalog access |
| 3389/tcp | RDP | Remote desktop access |
| 5985/tcp | WinRM | Windows remote management |
| 9389/tcp | ADWS | Active Directory Web Services |
| High TCP ports | RPC | Dynamic RPC communication |

The exposed services indicated that the target was a Domain Controller. Port `9389` was particularly relevant because it hosts Active Directory Web Services, which provides programmatic access to Active Directory through a web-service-based interface.

### Domain Identification

The scan identified the Domain Controller as `DC01.MILLENNIUM.CORP`, belonging to the `MILLENNIUM.CORP` domain.

We added the target's hostname and domain mapping to the local hosts file to facilitate name resolution during subsequent enumeration.

```text
10.1.136.17 DC01.MILLENNIUM.CORP MILLENNIUM.CORP DC01
```

This mapping allows the attack host to resolve the Domain Controller's hostname without relying exclusively on DNS.

---

## 2. Active Directory Enumeration

### ADWS Enumeration with SOAPy

With the Domain Controller identified, we focused on Active Directory enumeration through ADWS.

Active Directory Web Services provides directory operations through SOAP-based requests, allowing clients to interact with Active Directory through a web-service interface.

SOAPy was installed using `pipx`:

```bash
pipx install git+https://github.com/logangoins/SOAPy
```

We then enumerated domain users using the initial credentials:

```bash
SOAPy millennium.corp/tester:'Pencil Testers'@10.1.136.17 --users
```

This provided information about domain accounts and established a starting point for further directory analysis.

ADWS-based enumeration was particularly useful because it allowed us to interact with Active Directory through a different interface from conventional LDAP-based tooling.

### SOAPHound

To obtain a broader view of the Active Directory environment, we used SOAPHound, an ADWS-based collector designed to gather directory information for BloodHound analysis.

The collection was performed using the ADWS-only mode:

```bash
soaphound -d millennium.corp -u tester -p 'Pencil Testers' -c ADWSOnly --zip -dc 10.1.136.17
```

The collection produced data that could be imported into BloodHound for graph-based analysis. This allowed us to examine relationships between domain users, computer accounts, and permissions rather than relying solely on individual enumeration results.

### BloodHound Analysis

After importing the collected data into BloodHound, we analyzed the relationships between domain objects and identified a potential privilege-escalation path.

The graph revealed the following relationships:

| Source | Permission | Target |
|---|---|---|
| `tester` | GenericAll | `sully` |
| `sully` | GenericWrite | `DC01$` |

`GenericAll` provides extensive control over an Active Directory object and may allow operations such as modifying attributes or resetting credentials, depending on the target object and applicable restrictions.

`GenericWrite` allows modification of certain attributes on the target object. When those attributes are associated with authentication mechanisms, the permission can potentially be abused to establish alternative authentication material.

The identified relationships suggested a path from the initial user to `sully`, followed by a potential escalation path involving the Domain Controller's computer account, `DC01$`. This became the focus of the exploitation phase.

---

## 3. Exploitation

### Shadow Credentials — sully

The first identified relationship was `GenericAll` from `tester` over `sully`. Rather than relying on a conventional password-reset approach, we investigated the Shadow Credentials technique.

Shadow Credentials abuse involves modifying the `msDS-KeyCredentialLink` attribute of an Active Directory account to associate additional key credential material with that account.

This attribute is associated with key-based authentication mechanisms and, under specific conditions, can be modified to establish alternative authentication material for the target account.

The identified `GenericAll` relationship provided the permission context for investigating Shadow Credentials against `sully`. The directory modification was performed through ADWS using SOAPy.

### PKINIT Authentication

Following the Shadow Credentials operation, the generated certificate material was used for Kerberos public-key authentication.

PKINIT is an extension to the Kerberos protocol that allows public-key cryptography to be used during the initial authentication exchange. Instead of relying solely on password-derived credentials, the client can authenticate using certificate-associated key material.

In the Shadow Credentials attack path, PKINIT can be used to authenticate as the targeted account through the Domain Controller. Under the applicable conditions, the authentication process can provide a Kerberos Ticket Granting Ticket (TGT) and the account's NT hash.

This stage represents the transition from the initial `tester` context to the authentication context associated with `sully`, enabling further investigation of the permission relationship identified in BloodHound.

---

## 4. Post-Exploitation

### Pivoting to DC01$

The next identified relationship involved `GenericWrite` from `sully` over the Domain Controller's computer object, `DC01$`.

Computer accounts are Active Directory objects and can have attributes associated with authentication mechanisms. The previously identified permission suggested that certain attributes on the computer object might be modifiable, potentially allowing the Shadow Credentials technique to be applied again.

Using the authentication context associated with `sully`, the next stage involved investigating the modification of the `msDS-KeyCredentialLink` attribute on `DC01$`.

This operation would associate additional key credential material with the Domain Controller's computer account, potentially establishing an alternative authentication path to the machine account.

### Authenticating as DC01$

Following the Shadow Credentials operation against `DC01$`, the generated certificate material could be used for PKINIT authentication against the Domain Controller.

Successful certificate-based authentication in this context may provide a TGT and the NT hash associated with the computer account. However, possessing a valid Kerberos credential does not automatically guarantee that it can be used directly with every service.

Kerberos service authentication depends on the service principal name (SPN) associated with the ticket and the identity expected by the target service. This distinction becomes particularly relevant when attempting to authenticate to WinRM.

### Kerberos S4U and WinRM

The final stage of the identified attack path involved Kerberos service-ticket manipulation using the Service for User (S4U) extensions.

S4U2Self allows a service to request a service ticket to itself on behalf of another user under specific conditions. The ability to use this mechanism depends on the account's privileges, delegation-related configuration, and the Kerberos environment.

In the investigated attack path, the Domain Controller's computer account was the authentication context associated with the final stage. The objective was to obtain a service ticket compatible with the HTTP service principal expected by WinRM, rather than relying on a ticket that was not suitable for the remote-management service.

WinRM provides remote management functionality over HTTP or HTTPS and relies on appropriate authentication and service identity configuration.

The final objective of this stage was to establish a remote session to `DC01` using the resulting Kerberos service-ticket context.

---

## 5. Impact Assessment

The identified relationships demonstrate how excessive Active Directory permissions can create interconnected escalation paths involving multiple domain objects.

The investigated attack path consisted of:

1. Initial access as `tester`.
2. Identification of `GenericAll` over `sully`.
3. Shadow Credentials investigation against `sully`.
4. PKINIT-based Kerberos authentication.
5. Identification of `GenericWrite` over `DC01$`.
6. Shadow Credentials investigation against the Domain Controller's computer account.
7. Kerberos service-ticket manipulation.
8. Investigation of privileged remote access through WinRM.

If successfully completed, such a chain could result in compromise of the Domain Controller and potentially the entire Active Directory domain, depending on the privileges obtained and the environment's configuration.

---

## 6. Remediation

The identified attack path highlights several areas requiring defensive attention:

- **Review Active Directory ACLs:** Remove unnecessary `GenericAll`, `GenericWrite`, and other excessive permissions from users and computer accounts.
- **Audit `msDS-KeyCredentialLink`:** Monitor changes to key credential attributes, particularly modifications performed by unexpected principals.
- **Restrict ADWS exposure:** Limit access to Active Directory Web Services to trusted systems and authorized administrative workflows.
- **Monitor Kerberos authentication:** Investigate suspicious certificate-based authentication, unusual TGT acquisition, and unexpected service-ticket requests.
- **Review delegation configuration:** Audit delegation-related permissions and configurations across users, computer accounts, and services.
- **Restrict remote administration:** Limit WinRM access to authorized hosts and administrative accounts.
- **Monitor Domain Controller computer accounts:** Investigate unusual directory modifications or authentication activity involving Domain Controller computer accounts.

---

## 7. Conclusion

Millennium demonstrates how misconfigured Active Directory permissions can create interconnected attack paths involving multiple domain objects.

The investigation focused on ADWS-based enumeration, BloodHound relationship analysis, ACL abuse, Shadow Credentials, PKINIT, and Kerberos service-ticket manipulation.

The identified permission relationships illustrated how access to one domain account could potentially be chained into a path involving a Domain Controller's computer account.

The key takeaway is that restricting traditional enumeration protocols alone is insufficient to prevent Active Directory attacks. Effective security requires auditing directory permissions, monitoring key credential attribute modifications, reviewing Kerberos authentication and delegation configurations, and restricting remote-management access to authorized systems.
