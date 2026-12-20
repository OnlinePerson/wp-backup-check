# WP Backup Check

A read-only Python command-line tool that checks a WordPress backup archive
before you attempt a restore. It does not extract files, import SQL, upload
anything, or talk to WordPress. No third-party Python packages required.

## Quick start

Run with Python 3.12 (the version used for verification):

```sh
python3 wp_backup_check.py site-backup.zip
python3 wp_backup_check.py site-backup.tar.gz --json
python3 -m unittest discover -s tests -v
```

Also accepts `.tgz` and uncompressed `.tar`. The defaults cap the
uncompressed scan at 2 GiB and the archive at 100,000 entries. Override the
scan size with `--max-mib` for a known large backup. The archive is read
sequentially for tar; ZIP entries are streamed after central directory parsing.

## What it checks

- ZIP member CRCs and sizes, or TAR headers and sizes; gzip adds stream CRC.
- A conventional WordPress tree with nonempty `wp-load.php`,
  `wp-admin/admin.php`, `wp-includes/version.php`, `wp-config.php` and at
  least one nonempty file under `wp-content/`.
- One nonempty `.sql` or `.sql.gz` member, under the site folder or its
  parent. For SQL.GZ only presence is checked, not the inner gzip or SQL.
- Common unsafe entry names, duplicate normalized paths, links, sparse or
  special files; encrypted ZIPs are not supported.

Exit code 0 means these checks passed, 1 means missing or ambiguous markers,
and 2 means the input could not be checked. Reports never print file contents.

## Limits

This is **not a restore test** or a security scan. It cannot confirm that the
database matches the site, that an inner SQL dump is valid, or that WordPress
will boot. It expects one conventional installation in a ZIP or TAR archive.
Partial backups, multisite/custom layouts, separate database dumps and
plugin-specific formats are not supported by this first version. Presence and
CRC checks do not establish provenance or authenticity.
