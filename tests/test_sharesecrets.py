import argparse

from sharesecrets import cli, rules


def ids(text):
    return {h["rule"] for h in rules.scan_text(text)}


def test_name_rules():
    def names(p):
        return {r.id for r in rules.scan_name(p)}
    assert names("IT\\keys\\id_rsa") == {"private-key"}
    assert names("backup\\ntds.dit") == {"ntds-dit"}
    assert names("Windows\\Panther\\Unattend.xml") == {"unattend"}
    assert names("HR\\Passwords 2024.xlsx") == {"credentials-file"}
    assert names("vm\\dc01.vhdx") == {"vm-disk"}
    assert names("regback\\SAM") == {"registry-hive"}
    assert names("docs\\report.docx") == set()


def test_content_rules():
    assert ids("net use Z: \\\\fs\\d /user:CORP\\svc Backup#2019") == {"net-use-password"}
    assert ids('<add connectionString="Server=s;User Id=a;Password=Erp2020!;" />') == {"connection-string-password"}
    assert ids("$p = ConvertTo-SecureString 'S3cr3t!' -AsPlainText -Force") == {"securestring-plaintext"}
    assert ids("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY") == {"aws-secret-key"}
    assert ids("key=AKIAIOSFODNN7EXAMPLE") == {"aws-access-key"}
    assert ids('<Properties cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw" userName="admin"/>') == {"gpp-cpassword"}
    assert ids("-----BEGIN RSA PRIVATE KEY-----") == {"private-key-block"}
    assert ids("db_password: hunter22") == {"password-assignment"}
    assert ids("url = ftp://backup:Sup3rSecret@10.0.0.9/") == {"url-credentials"}


def test_no_false_positives():
    assert ids("password = $env:PASSWORD") == set()
    assert ids("Password: ********") == set()
    assert ids("<Password><Value></Value></Password>") == set()
    assert ids("require_password=true") == set()
    assert ids("just a shopping list") == set()


def test_masking():
    hits = rules.scan_text("net use Z: \\\\fs\\d /user:CORP\\svc Backup#2019")
    assert hits[0]["secret"] == "Ba********9" and "Backup#2019" not in hits[0]["context"]
    shown = rules.scan_text("net use Z: \\\\fs\\d /user:CORP\\svc Backup#2019", show=True)
    assert shown[0]["secret"] == "Backup#2019"
    assert rules.mask("abc") == "***"


def test_decode_utf16_and_binary():
    assert "password" in rules.decode("password=abc".encode("utf-16"))
    assert rules.decode(bytes(range(256)) * 4) is None


def test_text_candidates():
    assert rules.is_text_candidate("a\\deploy.ps1") and rules.is_text_candidate(".env")
    assert not rules.is_text_candidate("a\\photo.jpg")


class FakeSMB:
    """A share in memory: {path: bytes} (directories implied)."""

    def __init__(self, files):
        self.files = files

    def list_dir(self, tid, path):
        prefix = (path + "\\") if path else ""
        seen, out = set(), []
        for f, data in self.files.items():
            if not f.startswith(prefix):
                continue
            rest = f[len(prefix):]
            name = rest.split("\\", 1)[0]
            if name in seen:
                continue
            seen.add(name)
            is_dir = "\\" in rest
            out.append({"name": name, "size": 0 if is_dir else len(data), "is_dir": is_dir, "mtime": 133000000000000000, "attrs": 0})
        return out

    def read_file(self, tid, path, limit):
        return self.files[path][:limit]


def _args(**kw):
    a = argparse.Namespace(max_depth=8, max_files=100, max_size=1 << 20, max_read=1 << 16, share_time=60, names_only=False,
                           no_skip=False, show_secrets=False)
    a.__dict__.update(kw)
    return a


def test_crawler_walks_and_skips_windows():
    files = {"IT\\scripts\\run.bat": b"net use x: \\\\a\\b /user:d\\u Passw0rd1", "IT\\keys\\id_rsa": b"x",
             "Windows\\System32\\secret.txt": b"password=hidden123", "notes.txt": b"nothing here"}
    cr = cli.Crawler(FakeSMB(files), "10.0.0.5", "data", 1, _args(), "anonymous")
    cr.walk()
    found = {(h["path"], h["rule"]) for h in cr.hits}
    assert found == {("IT\\scripts\\run.bat", "net-use-password"), ("IT\\keys\\id_rsa", "private-key")}
    assert cr.files == 3


def test_crawler_names_only_and_limits():
    files = {"a\\pw.txt": b"password=abcdef", "b\\c\\d\\e.kdbx": b"\x00"}
    cr = cli.Crawler(FakeSMB(files), "h", "s", 1, _args(names_only=True, max_depth=1), "guest")
    cr.walk()
    assert [h["rule"] for h in cr.hits] == []  # pw.txt not read (names only); e.kdbx deeper than max depth
