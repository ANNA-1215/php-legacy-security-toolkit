#!/usr/bin/env bash
# webshell_hunt.sh - read-only PHP WebShell / backdoor hunting script
# Usage: sudo ./webshell_hunt.sh [WEBROOT] [DAYS]
#   WEBROOT  web root directory (default: /var/www)
#   DAYS     "recently modified" window in days (default: 30)
# Note: read-only; writes a report to the current directory. Hits are leads
#       only and need manual review; false positives are expected.

set -u
WEBROOT="${1:-/var/www}"
DAYS="${2:-30}"
OUT="webshell_report_$(hostname)_$(date +%F_%H%M%S).txt"
PHP_EXT='*.php *.phtml *.php3 *.php4 *.php5 *.php7 *.pht *.phar *.inc'

if [ ! -d "$WEBROOT" ]; then
  echo "Directory not found: $WEBROOT" >&2
  exit 1
fi

# Directories to skip; adjust as needed
EXCLUDES=(--exclude-dir=node_modules --exclude-dir=.git)

# Extension filter for find
FIND_EXT=( \( -iname '*.php' -o -iname '*.phtml' -o -iname '*.php[0-9]' \
             -o -iname '*.pht' -o -iname '*.phar' -o -iname '*.inc' \) )

# Include arguments for grep
GREP_INC=()
for e in $PHP_EXT; do GREP_INC+=(--include="$e"); done

log()     { echo -e "$*" | tee -a "$OUT"; }
section() { log "\n==================== $* ===================="; }

# Scan PHP files by regex; prints file:line:content (cut to 200 chars), max 200 hits
scan() {
  local title="$1" regex="$2"
  section "$title"
  grep -rEnI "${EXCLUDES[@]}" "${GREP_INC[@]}" -e "$regex" "$WEBROOT" 2>/dev/null \
    | cut -c1-200 | head -n 200 | tee -a "$OUT"
}

log "WebShell hunt report  host: $(hostname)  time: $(date)"
log "WEBROOT=$WEBROOT  DAYS=$DAYS"

# ------------- A. Code signature scan -------------
scan "A1 Request variables passed straight into command/code execution functions" \
  '(eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)[[:space:]]*\([[:space:]]*@?\$_(GET|POST|REQUEST|COOKIE|SERVER)'

scan "A2 eval/assert combined with decode/decompress functions (obfuscation)" \
  '(eval|assert)[[:space:]]*\([[:space:]]*@?(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|rawurldecode|strrev|convert_uudecode|hex2bin)'

scan "A3 Classic one-line webshell patterns" \
  '@?(eval|assert)[[:space:]]*\([[:space:]]*\$_(POST|GET|REQUEST)\[|\$_(POST|GET|REQUEST)\[[^]]+\]\(\$_(POST|GET|REQUEST)'

scan "A4 preg_replace /e modifier (code execution on old PHP)" \
  "preg_replace[[:space:]]*\([[:space:]]*['\"].*/[a-zA-Z]*e[a-zA-Z]*['\"]"

scan "A5 Callback functions controlled by request parameters" \
  '(array_map|array_filter|call_user_func(_array)?|usort|uasort|uksort|array_walk|register_shutdown_function|register_tick_function|ob_start)[[:space:]]*\([[:space:]]*@?\$_(GET|POST|REQUEST|COOKIE)'

scan "A6 Variable functions / variable variables controlled by the request" \
  '\$[A-Za-z_][A-Za-z0-9_]*[[:space:]]*\([[:space:]]*\$_(GET|POST|REQUEST|COOKIE)|\$\$[A-Za-z_]+[[:space:]]*=[[:space:]]*\$_(GET|POST|REQUEST)'

scan "A7 create_function / dynamic include of request parameters" \
  'create_function[[:space:]]*\(|(include|require)(_once)?[[:space:]]*\(?[[:space:]]*\$_(GET|POST|REQUEST|COOKIE)'

scan "A8 File written with request-controlled content (backdoor drop)" \
  '(file_put_contents|fwrite|fputs)[[:space:]]*\(.*\$_(GET|POST|REQUEST|COOKIE)'

scan "A9 chr() / hex / octal string-building obfuscation" \
  '(chr\([0-9]+\)[[:space:]]*\.[[:space:]]*){4,}|(\\x[0-9a-fA-F]{2}){8,}|(\\[0-7]{3}){8,}'

scan "A10 Known WebShell tool signatures" \
  'c99shell|r57shell|b374k|WSO[[:space:]]*[0-9.]+|FilesMan|Godzilla|AntSword|Behinder|weevely|IndoXploit|Mini[[:space:]]*Shell|PHPSpy|wolf[[:space:]]*shell'

scan "A11 Remote code fetched and executed" \
  "(eval|include|require)(_once)?[[:space:]]*\(?[[:space:]]*(file_get_contents|curl_exec|fopen)[[:space:]]*\([[:space:]]*[\"']https?://"

scan "A12 Runtime environment tampering (common in backdoor preambles)" \
  "(ini_set|ini_restore)[[:space:]]*\([[:space:]]*['\"](disable_functions|open_basedir|display_errors)['\"]|error_reporting[[:space:]]*\([[:space:]]*0"

# ------------- B. Very long lines / encoded payloads -------------
section "B1 PHP files with a line longer than 2000 characters (possible encoded payload)"
find "$WEBROOT" -type f "${FIND_EXT[@]}" -size -2M 2>/dev/null | while read -r f; do
  m=$(awk '{ if (length($0) > m) m = length($0) } END { print m+0 }' "$f")
  [ "$m" -gt 2000 ] && echo "$f  (longest line ${m})"
done | head -n 100 | tee -a "$OUT"

# ------------- C. Unusual file locations and attributes -------------
section "C1 Scripts inside upload/cache/static directories"
find "$WEBROOT" -type f "${FIND_EXT[@]}" 2>/dev/null \
  | grep -Ei '/(upload|uploads|attachment|attachments|files|images?|img|static|cache|tmp|temp|data|storage|runtime|logs?)/' \
  | head -n 200 | tee -a "$OUT"

section "C2 Image/text extensions containing PHP tags (image webshells)"
grep -rlI "${EXCLUDES[@]}" -E '<\?php|<\?=|eval[[:space:]]*\(' \
  --include='*.jpg' --include='*.jpeg' --include='*.png' --include='*.gif' \
  --include='*.bmp' --include='*.ico' --include='*.txt' --include='*.log' \
  "$WEBROOT" 2>/dev/null | head -n 100 | tee -a "$OUT"

section "C3 Double extensions / trailing spaces or dots"
find "$WEBROOT" -type f 2>/dev/null \
  | grep -Ei '\.(php|phtml|phar)\.[a-z0-9]+$|\.(jpg|png|gif|txt)\.(php|phtml)$|\.php[[:space:]]+$|\.php\.$' \
  | head -n 100 | tee -a "$OUT"

section "C4 Hidden files (leading dot, common legitimate ones excluded)"
find "$WEBROOT" -type f -name '.*' ! -name '.htaccess' ! -name '.gitignore' ! -name '.gitattributes' \
  ! -name '.env*' ! -name '.editorconfig' ! -name '.DS_Store' ! -path '*/.git/*' 2>/dev/null \
  | head -n 100 | tee -a "$OUT"

section "C5 Script files added/modified in the last ${DAYS} days"
find "$WEBROOT" -type f "${FIND_EXT[@]}" -mtime -"$DAYS" \
  -printf '%TY-%Tm-%Td %TH:%TM  %u:%g  %m  %p\n' 2>/dev/null | sort -r | head -n 300 | tee -a "$OUT"

section "C6 ctime much newer than mtime (mtime may have been forged with touch)"
find "$WEBROOT" -type f "${FIND_EXT[@]}" -printf '%T@ %C@ %p\n' 2>/dev/null \
  | awk '{ d=$2-$1; if (d>86400*30) { $1=""; $2=""; print substr($0,3) "  (ctime is " int(d/86400) " days newer than mtime)" } }' \
  | head -n 100 | tee -a "$OUT"

section "C7 World-writable PHP files"
find "$WEBROOT" -type f "${FIND_EXT[@]}" -perm -o+w 2>/dev/null | head -n 100 | tee -a "$OUT"

# ------------- D. Persistence and config-level backdoors -------------
section "D1 Dangerous directives in .htaccess / .user.ini"
find "$WEBROOT" -type f \( -name '.htaccess' -o -name '.user.ini' \) 2>/dev/null | while read -r f; do
  grep -HnEi 'auto_prepend_file|auto_append_file|AddType.*php|AddHandler.*php|php_value|SetHandler|RewriteRule.*\.(jpg|png|gif|txt)' "$f" 2>/dev/null
done | tee -a "$OUT"

section "D2 auto_prepend/append and key settings in php.ini"
{
  for ini in $(php --ini 2>/dev/null | grep -oE '/[^ ]+\.ini' | sort -u) /etc/php*/*/*/php.ini /etc/php.ini; do
    [ -f "$ini" ] && grep -HnE '^[[:space:]]*(auto_prepend_file|auto_append_file|disable_functions|open_basedir)' "$ini"
  done
} 2>/dev/null | sort -u | tee -a "$OUT"

section "D3 Scheduled tasks (including web users)"
{
  ls -la /etc/cron* /var/spool/cron* 2>/dev/null
  for u in www-data apache nginx www nobody; do
    if id "$u" >/dev/null 2>&1; then echo "--- crontab: $u"; crontab -u "$u" -l 2>/dev/null; fi
  done
  echo "--- Suspicious keywords"
  grep -rEn 'curl|wget|base64|/tmp/|/dev/shm|nc |bash -i|python -c|perl -e' /etc/cron* /var/spool/cron* 2>/dev/null
} | tee -a "$OUT"

section "D4 Unusual processes owned by web users / unusual outbound connections"
{
  ps -eo user,pid,ppid,etime,cmd 2>/dev/null \
    | grep -E '^(www-data|apache|nginx|www|nobody)' \
    | grep -vE 'php-fpm|nginx|apache|httpd'
  echo "--- Outbound connections (ESTABLISHED, excluding 80/443/3306/6379)"
  (ss -tnp 2>/dev/null || netstat -tnp 2>/dev/null) | grep -E 'ESTAB' | grep -vE ':(80|443|3306|6379)[[:space:]]'
} | head -n 100 | tee -a "$OUT"

section "D5 Suspicious scripts or executables in /tmp /var/tmp /dev/shm"
find /tmp /var/tmp /dev/shm -type f \( -name '*.php' -o -name '*.sh' -o -perm -u+x \) 2>/dev/null \
  | head -n 50 | tee -a "$OUT"

# ------------- E. Compare against the official package (manual) -------------
# Unpack the same version of the official source to /tmp/official, then run:
#   diff -rq /tmp/official "$WEBROOT" | grep -v 'Only in .*: uploads'

# ------------- F. File hash baseline -------------
section "F File hash baseline"
BASE="webshell_baseline_$(date +%F).sha256"
find "$WEBROOT" -type f "${FIND_EXT[@]}" -print0 2>/dev/null | xargs -0 -r sha256sum > "$BASE" 2>/dev/null
log "Baseline written: $BASE  (later, run sha256sum -c $BASE to find changed files)"

section "Done"
log "Report: $OUT"
log "Note: hits are leads only. Review each one manually and check web access logs to see whether the file was ever requested from outside."
log "If a backdoor is found: isolate and preserve evidence (back up the sample and logs), do not delete it right away; find and fix the entry point first, then clean up."
