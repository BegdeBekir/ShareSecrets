# ShareSecrets

[![CI](https://github.com/BegdeBekir/ShareSecrets/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/ShareSecrets/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Crawl readable SMB shares for passwords, private keys, password vaults, unattend files, connection strings, cloud keys and VM disks — secrets masked by default.**

Readable file shares are the most common source of credentials in an internal test: deployment scripts with `net use`
passwords, `web.config` connection strings, unattend.xml files with the local administrator password, KeePass
databases, SSH keys, `.env` files with cloud keys, and backups of whole virtual machines.

ShareSecrets walks every share a session can read — anonymous, guest, or the account you give with `-u` — checks each
file name against a list of high-value files and scans the first part of each text file for secrets. Every finding
points to the exact file and line. Secrets are masked in all output unless you pass `--show-secrets`.

Step **7** of the internal network pentest toolkit — see [the full list](#the-toolkit).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `share-secret-ntds-dit / registry-hive / shadow-file` | critical | ntds.dit, SAM / SYSTEM / SECURITY hive copies, Unix shadow files |
| `share-secret-gpp-cpassword` | critical | Group Policy Preferences cpassword (MS14-025) |
| `share-secret-private-key / private-key-block` | high | SSH / TLS private keys, .pfx / .p12 / .ppk / keystores |
| `share-secret-password-vault` | high | KeePass, Password Safe, 1Password exports |
| `share-secret-unattend / unattend-password` | high | Windows unattended-setup files and the passwords in them |
| `share-secret-vm-disk` | high | .vmdk / .vhdx / .qcow2 / .vdi / .ova disks |
| `share-secret-net-use-password / securestring-plaintext / connection-string-password` | high | Passwords in scripts and connection strings |
| `share-secret-aws-access-key / aws-secret-key / github-token / slack-token / azure-storage-key` | high | Cloud and SaaS tokens |
| `share-secret-kerberos-ticket` | high | Keytabs, .kirbi and .ccache tickets |
| `share-secret-credentials-file / remote-access-config / database-backup / env-file` | medium | Files named like credential lists, saved RDP / VPN / WinSCP sessions, database dumps, .env / wp-config / appsettings |
| `share-secret-password-assignment / url-credentials` | medium | `password = …` in configs and scripts, `scheme://user:pass@host` URLs |

## How it works

For each host the tool opens sessions in order (your account, then anonymous, then guest), lists disk shares over
SRVSVC (or tries `--share` names), and walks each readable share depth-first with SMB2 QUERY_DIRECTORY. Files are
opened with read access only. Content is scanned only for text-like files (scripts, configs, XML, INI, JSON, logs …)
up to `--max-size`, reading at most `--max-read` bytes each; UTF-16 files are decoded. Windows, Program Files,
AppData, .git and similar trees are skipped unless `--no-skip`.

Limits keep it polite on large file servers: `--max-depth`, `--max-files` per share and `--share-time` per share.
False positives are filtered (`password = $env:PASSWORD`, `********`, `true`, empty values), and a generic
`password=` match on a line already caught by a specific rule is dropped.

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/ShareSecrets
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/ShareSecrets/releases/latest) and `pip install` it. Without installing: `python -m sharesecrets …` from a checkout.

## Usage

```bash
# everything anonymous / guest can read
sharesecrets 10.0.0.20

# as a normal domain user, hosts from SMBAudit
sharesecrets --from smb.json -u alice -p 'Summer2026!' -d CORP -o secrets.json

# one share, file names only (reads no content)
sharesecrets 10.0.0.20 --share Finance --names-only

# show secrets in clear for the report evidence
sharesecrets 10.0.0.20 --show-secrets -o secrets.md
```

Example output (from the [test lab](#tested-against)):

```text
SEVERITY  FILE                                             RULE                        MATCH                                                         SESSION
--------  -----------------------------------------------  --------------------------  ------------------------------------------------------------  ---------
high      \\10.77.0.20\finance\backup\web\web.config:3     connection-string-password  <add name="db" connectionString="Server=sql01;Database=erp;…  anonymous
high      \\10.77.0.20\finance\deploy\unattend.xml:1       unattend-password           <unattend><AutoLogon><Password><Value>UA************=</Valu…  anonymous
high      \\10.77.0.20\public\IT\keys\id_rsa:1             private-key-block           -----BEGIN OPENSSH PRIVATE KEY-----                           anonymous
high      \\10.77.0.20\public\IT\keys\passwords.kdbx       password-vault              Password manager database (crackable offline)                 anonymous
high      \\10.77.0.20\public\IT\scripts\deploy.ps1:1      securestring-plaintext      $pw = ConvertTo-SecureString 'De*********1' -AsPlainText -F…  anonymous
high      \\10.77.0.20\public\IT\scripts\map_drives.bat:2  net-use-password            net use Z: \\files01\finance /user:LAB\svc_backup Ba*******…  anonymous
high      \\10.77.0.20\public\Users\bob\Desktop\.env:1     aws-access-key              AWS_ACCESS_KEY_ID=AK************E                             anonymous
medium    \\10.77.0.20\finance\backup\erp_2023.bak         database-backup             Database backup / dump                                        anonymous
```

### Tool options

| Option | Meaning |
|---|---|
| `--share NAME` | crawl only these shares (repeatable) |
| `--names-only` | match file names only; read no content |
| `--show-secrets` | print secrets in clear (default masked) |
| `--max-depth / --max-files / --max-size / --max-read / --share-time` | crawl limits (8 levels, 20000 files, 5 MiB, 512 KiB, 600 s) |
| `--include-admin` | also crawl C$, D$ … (needs admin rights) |
| `--no-skip` | also enter Windows, Program Files, AppData, .git … |
| `-u / -p / -d / -H` | crawl as this account as well |
| `--no-anonymous` | only use the account from -u |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
smbaudit 10.0.0.0/24 -o smb.json
sharesecrets --from smb.json -u alice -p 'Summer2026!' -d CORP -o secrets.json -o secrets.md
```

## Safety

Read-only: files and directories are opened with read access only and nothing is written, renamed or deleted. Reading
updates a file's last-access time on servers that track it. Secrets are masked in the table, JSON, CSV and Markdown
unless `--show-secrets` is given — keep the output files as confidential as the shares themselves.

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. A share seeded with fake secrets: ShareSecrets found the net use password, the SecureString password, the web.config connection string, unattend.xml, an SSH key, a KeePass file, AWS keys in a .env file and a database backup, and ignored the harmless notes file.

## The toolkit

One tool per step of an internal network penetration test. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation.

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 4 | [LegacyWindows](https://github.com/BegdeBekir/LegacyWindows) | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | [VersionHunter](https://github.com/BegdeBekir/VersionHunter) | End-of-life software and versions with known critical CVEs |
| 6 | [SMBAudit](https://github.com/BegdeBekir/SMBAudit) | SMB signing, SMB1, null sessions, guest access, readable / writable shares |
| 7 | **ShareSecrets** | Passwords, keys, vaults, unattend files and backups inside readable shares |

## License

MIT — see [LICENSE](LICENSE).
