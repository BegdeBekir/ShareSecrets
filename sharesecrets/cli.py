"""ShareSecrets — crawls readable SMB shares for passwords, keys and sensitive files.

Opens files read-only, reads at most ``--max-read`` bytes of text files, and masks every secret it prints unless
``--show-secrets`` is given."""
from __future__ import annotations

import functools
import json
import os
import struct
import time
from datetime import datetime, timezone

from . import __version__
from . import _core as core
from . import _smb as smb
from . import rules

ALL_DIALECTS = (0x0202, 0x0210, 0x0300, 0x0302, 0x0311)
ADMIN_SHARES = {"ADMIN$", "IPC$", "PRINT$"}
SKIP_DIRS = {"windows", "winsxs", "$recycle.bin", "system volume information", "program files", "program files (x86)",
             "programdata", "node_modules", ".git", "__pycache__", "appdata"}
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _filetime(ft: int) -> str:
    if not ft:
        return ""
    return datetime.fromtimestamp((ft - 116444736000000000) / 1e7, timezone.utc).strftime("%Y-%m-%d")


def connect(host: str, args, label: str):
    c = smb.SMB2(host, args.smb_port, args.timeout)
    try:
        c.negotiate(ALL_DIALECTS)
        if label == "user":
            nthash = bytes.fromhex(args.hashes.split(":")[-1]) if args.hashes else b""
            c.login(args.user, args.password or "", args.domain or "", nthash)
        elif label == "guest":
            c.login("guest", "")
        else:
            c.login("")
        c.enable_signing()
        return c
    except (smb.SMBError, OSError, ConnectionError, struct.error, ValueError):
        c.close()
        return None


class Crawler:
    def __init__(self, c, host: str, share: str, tree_id: int, args, session: str):
        self.c, self.host, self.share, self.tid, self.args, self.session = c, host, share, tree_id, args, session
        self.files = 0
        self.bytes_read = 0
        self.hits: list[dict] = []
        self.deadline = time.monotonic() + args.share_time

    def walk(self, path: str = "", depth: int = 0) -> None:
        if depth > self.args.max_depth or self.files >= self.args.max_files or time.monotonic() > self.deadline:
            return
        try:
            entries = self.c.list_dir(self.tid, path)
        except (smb.SMBError, OSError, ConnectionError, struct.error):
            return
        for e in entries:
            full = (path + "\\" + e["name"]).lstrip("\\")
            if e["is_dir"]:
                if e["name"].lower() not in SKIP_DIRS or self.args.no_skip:
                    self.walk(full, depth + 1)
                continue
            self.files += 1
            if self.files > self.args.max_files:
                return
            self.check_file(full, e)

    def _hit(self, path: str, e: dict, rule: str, severity: str, title: str, kind: str, **kw) -> None:
        self.hits.append(dict(host=self.host, share=self.share, path=path, size=e["size"], modified=_filetime(e["mtime"]),
                              session=self.session, kind=kind, rule=rule, severity=severity, title=title, **kw))

    def check_file(self, path: str, e: dict) -> None:
        for r in rules.scan_name(path):
            self._hit(path, e, r.id, r.severity, r.title, "file name")
        if self.args.names_only or not rules.is_text_candidate(path) or e["size"] == 0 or e["size"] > self.args.max_size:
            return
        try:
            data = self.c.read_file(self.tid, path, self.args.max_read)
        except (smb.SMBError, OSError, ConnectionError, struct.error):
            return
        self.bytes_read += len(data)
        text = rules.decode(data)
        if text is None:
            return
        for h in rules.scan_text(text, self.args.show_secrets):
            self._hit(path, e, h["rule"], h["severity"], h["title"], "content", line=h["line"], context=h["context"], secret=h["secret"])


def crawl_host(host: str, args) -> list[dict]:
    order = (["user"] if args.user is not None else []) + ([] if args.no_anonymous else ["anonymous", "guest"])
    out: list[dict] = []
    done: set = set()
    for label in order:
        c = connect(host, args, label)
        if not c:
            continue
        try:
            try:
                names = [s.name for s in c.list_shares() if (s.type & 0x0FFFFFFF) == 0]
            except (smb.SMBError, OSError, ConnectionError, struct.error, ValueError):
                names = []
            names += [s for s in (args.share or []) if s not in names]
            for share in names:
                key = share.upper()
                if key in done or (key in ADMIN_SHARES or key.endswith("$") and key not in ("SYSVOL$",)) and not args.include_admin:
                    continue
                if args.share and not args.all_shares and share not in args.share:
                    continue
                try:
                    t = c.tree_connect(share)
                except (smb.SMBError, OSError, ConnectionError, struct.error):
                    continue
                try:
                    cr = Crawler(c, host, share, t.tree_id, args, label)
                    try:
                        c.list_dir(t.tree_id, "")
                    except (smb.SMBError, OSError, ConnectionError, struct.error):
                        continue
                    done.add(key)
                    cr.walk()
                    core.debug("%s\\%s: %d files, %d bytes read, %d hits" % (host, share, cr.files, cr.bytes_read, len(cr.hits)))
                    out += cr.hits
                    out.append({"host": host, "share": share, "session": label, "_stats": {"files": cr.files, "bytes_read": cr.bytes_read,
                                                                                           "truncated": cr.files >= args.max_files}})
                finally:
                    c.tree_disconnect(t.tree_id)
        finally:
            c.close()
    return out


def targets_from_smbaudit(path: str) -> list[str]:
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    rows = doc.get("results", []) if isinstance(doc, dict) else doc
    return [r["host"] for r in rows if isinstance(r, dict) and r.get("host")]


async def run(args) -> int:
    targets = core.build_targets(args, services=("smb", "microsoft-ds"), ports=(445,))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("sharesecrets", __version__, targets=len(hosts))
    core.info("sharesecrets: %d host(s)%s" % (len(hosts), "" if args.show_secrets else " (secrets masked; --show-secrets to reveal)"), args.quiet)
    res = await core.run_all(hosts, functools.partial(crawl_host, args=args), args.concurrency, args.rate, not args.quiet, "hosts")
    hits = []
    stats = []
    for r in res:
        for h in r or []:
            (stats if "_stats" in h else hits).append(h)
    hits = [h for h in hits if SEV_RANK[h["severity"]] >= SEV_RANK[args.min_severity]]
    grouped: dict = {}
    for h in hits:
        grouped.setdefault((h["host"], h["share"], h["path"]), []).append(h)
    for (host, share, path), hs in grouped.items():
        top = max(hs, key=lambda x: SEV_RANK[x["severity"]])
        what = "; ".join(sorted({x["title"] for x in hs}))
        ev = {"share": share, "path": path, "session": top["session"], "size": top["size"], "modified": top["modified"],
              "matches": [{k: x.get(k) for k in ("rule", "line", "context") if x.get(k) is not None} for x in hs][:10]}
        report.findings.append(core.Finding(host, 445, "share-secret-" + top["rule"], "%s in \\\\%s\\%s\\%s" % (top["title"], host, share, path),
                                            top["severity"], "%s (readable with a %s session)." % (what, top["session"]), ev,
                                            "Remove the file or the secret from the share, rotate every exposed credential, and restrict the share."))
    hits.sort(key=lambda h: (-SEV_RANK[h["severity"]], h["host"], h["share"], h["path"]))
    for h in hits:
        h["where"] = "\\\\%s\\%s\\%s" % (h["host"], h["share"], h["path"]) + (":%d" % h["line"] if h.get("line") else "")
        h["match"] = h.get("context") or h["title"]
    report.results = hits
    report.arguments = [{"share": s["share"], "host": s["host"], "session": s["session"], **s["_stats"]} for s in stats]
    core.write_report(report, args, COLUMNS)
    if not args.quiet:
        core.info("crawled %d share(s), %d file(s)" % (len(stats), sum(s["_stats"]["files"] for s in stats)), args.quiet)
    return 0


COLUMNS = [("severity", "SEVERITY"), ("where", "FILE"), ("rule", "RULE"), ("match", "MATCH"), ("session", "SESSION")]


def parser():
    p = core.base_parser("sharesecrets", "Crawl readable SMB shares for passwords, private keys, password vaults, unattend files, "
                         "connection strings, cloud keys, VM disks and registry hive copies. Secrets are masked by default.", __version__,
                         epilog="examples:\n  sharesecrets 10.0.0.20\n  sharesecrets --from smb.json -u alice -p 'Summer2026!' -d CORP -o secrets.json\n"
                                "  sharesecrets 10.0.0.20 --share Finance --names-only")
    g = p.add_argument_group("crawl")
    g.add_argument("--share", action="append", help="crawl only this share (repeatable); also tried when enumeration is denied")
    g.add_argument("--all-shares", action="store_true", help="with --share: crawl the listed shares and every other one")
    g.add_argument("--include-admin", action="store_true", help="also crawl administrative shares (C$, D$ …)")
    g.add_argument("--max-depth", type=int, default=8, help="directory depth (default %(default)s)")
    g.add_argument("--max-files", type=int, default=20000, help="files per share (default %(default)s)")
    g.add_argument("--max-size", type=int, default=5 << 20, help="skip content scan of files larger than this (default 5 MiB)")
    g.add_argument("--max-read", type=int, default=512 << 10, help="bytes read per file (default 512 KiB)")
    g.add_argument("--share-time", type=float, default=600, help="seconds per share before moving on (default %(default)s)")
    g.add_argument("--names-only", action="store_true", help="match file names only, read no file content")
    g.add_argument("--no-skip", action="store_true", help="also descend into Windows / Program Files / AppData / .git …")
    g.add_argument("--show-secrets", action="store_true", help="print secrets in clear (default: masked)")
    g.add_argument("--smb-port", type=int, default=445)
    a = p.add_argument_group("credentials (optional)")
    a.add_argument("-u", "--user", help="crawl as this account (in addition to anonymous / guest)")
    a.add_argument("-p", "--password")
    a.add_argument("-d", "--domain", default="")
    a.add_argument("-H", "--hashes", help="NT hash (LM:NT or NT)")
    a.add_argument("--no-anonymous", action="store_true", help="do not try anonymous / guest sessions")
    p.set_defaults(concurrency=8, timeout=10.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
