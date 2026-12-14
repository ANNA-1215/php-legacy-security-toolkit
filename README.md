# PHP Legacy Security Toolkit

[![CI](https://github.com/ANNA-1215/php-legacy-security-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/ANNA-1215/php-legacy-security-toolkit/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A small, practical toolkit for security-reviewing long-running legacy PHP projects:

| Path | What it is |
|---|---|
| `semgrep/php-sqli.yml` | Custom Semgrep rules for SQL injection in legacy PHP (taint analysis plus broader pattern rules) |
| `semgrep/php-sqli.php` | Test cases for the rules (`semgrep --test`) |
| `tools/webshell_hunt.sh` | Read-only shell script that hunts for PHP webshells and backdoors |
| `checklist/php_security_scan_checklist.xlsx` | 98-item scan checklist with status tracking, progress summary and a vulnerability log |

> **Authorized use only.** Run these tools only against systems you own or have
> explicit written permission to test. Run active testing (DAST, sqlmap, brute force)
> on a staging copy, never directly on production. On production, do read-only checks only.

## Quick start

### 1. Hunt for webshells and backdoors (read-only)

```bash
sudo bash tools/webshell_hunt.sh /var/www 30
```

Arguments: web root and the number of days for "recently modified" files.
It writes a text report and a SHA-256 baseline of all PHP files to the current directory.
It never modifies or deletes anything.

If something is found: isolate, preserve evidence (copy the sample and logs), find and fix
the entry point, and only then clean up. Rotate all credentials.

### 2. Static analysis with Semgrep

```bash
pip install semgrep
semgrep --config semgrep/php-sqli.yml /path/to/your/code --metrics=off
semgrep --test semgrep/          # verify the rules themselves
```

No clone needed — run the rules straight from GitHub:

```bash
semgrep --config https://raw.githubusercontent.com/ANNA-1215/php-legacy-security-toolkit/main/semgrep/php-sqli.yml \
        /path/to/your/code --metrics=off
```

What the rules do:

- `php-sqli-taint` (ERROR): request data flowing into SQL execution functions. Only numeric
  casts count as sanitizers; `addslashes` / `real_escape_string` do not.
- `php-sqli-string-concat`, `php-sqli-sprintf-implode`, `php-sqli-escape-unquoted` (WARNING):
  broad pattern rules that also catch custom DB wrappers and cross-file flows. Expect noise
  on values that were already cast; review manually.
- `php-legacy-mysql-extension`, `php-pdo-emulate-prepares` (INFO): inventory rules to scope the audit.

Add your project's own DB wrapper method names to `pattern-sinks` in rule 1 for the biggest
improvement. Semgrep OSS taint tracking does not cross files, so pair it with
`psalm --taint-analysis`.

### 3. Work through the checklist

Open `checklist/php_security_scan_checklist.xlsx`. Fill in the yellow columns on the
Checklist sheet; the Summary sheet tracks progress automatically; log findings on the
Vulnerability Log sheet.

## Limitations

- `webshell_hunt.sh` is signature and heuristic based. A clean report does **not** prove a
  server is clean. Combine it with a malware scanner, file integrity monitoring and log review.
- Several checks (long lines, callbacks controlled by request data) will flag minified or
  obfuscated third-party libraries. Treat hits as leads, and prioritize files that match on
  several checks (for example: new file + upload directory + code-execution pattern).
- Remote scanners that infer PHP versions from banners can be wrong behind CDNs/WAFs or on
  distro builds with backported fixes. Check the version on the server itself.

## Keeping up with PHP core security

PHP core has had a run of critical RCE fixes recently (for example the "PHP2Shell" pair
CVE-2026-109618 / CVE-2026-109619 fixed on 2026-10-21, followed by further critical fixes on
2026-11-19). Always run the latest security release of a supported branch and check
https://www.php.net/supported-versions.php and https://www.php.net/security. Versions below
8.2 no longer receive upstream patches. This toolkit does not replace patching.

## Contributing

Issues and pull requests are welcome, especially for false positives, false negatives and new
rules. Every new Semgrep rule needs `ruleid:` and `ok:` test cases in `semgrep/php-sqli.php`
(or a new `<rules-file>.php` next to its YAML file). CI runs `semgrep --test`, `bash -n` and ShellCheck.

## License

MIT. See `LICENSE`.
