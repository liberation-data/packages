#!/usr/bin/env bash
# check() takes its condition as code in single quotes and evals it, so variables in it are meant to expand later and
# variables set for it are used there.
# shellcheck disable=SC2016,SC2034
# Tests scripts/new-signing-key.sh with a stub gh, in a throwaway HOME and a copy of the scripts: no real key, no real
# GitHub. Checks that the private key reaches only gh's stdin, never a command line or the output; that the backups
# decrypt; that the public key is written and the temporary GNUPGHOME is gone; and that it refuses to run twice or to
# put a backup inside the repository; that a failure after the key is made leaves no temporary GNUPGHOME; and that a
# passphrase typed at a terminal is kept as typed.
#
#   test/signing-key-test.sh <empty work folder>
set -euo pipefail
work=${1:?usage: signing-key-test.sh <empty work folder>}
mkdir -p "$work"
work=$(cd "$work" && pwd -P)
[ -z "$(ls -A "$work")" ] || { echo "$work must be empty" >&2; exit 1; }
src=$(cd "$(dirname "$0")/.." && pwd -P)

mkdir -p "$work/home" "$work/bin" "$work/repo/scripts" "$work/backup" "$work/tmp" "$work/gh"
# This test's own gpg calls (reading what the script wrote) use a keyring of their own, not the caller's.
export GNUPGHOME="$work/check-gnupg"
install -d -m 700 "$GNUPGHOME"
# Decrypting the backups starts a gpg-agent for this home: stop it however the test ends.
stop_agent() { gpgconf --homedir "$GNUPGHOME" --kill all >/dev/null 2>&1 || true; }
trap stop_agent EXIT
trap 'exit 130' INT TERM
cp "$src/scripts/new-signing-key.sh" "$work/repo/scripts/"
cat > "$work/bin/gh" <<'EOF'
#!/usr/bin/env bash
# Stub gh: logs its arguments; keeps what `secret set` reads on stdin.
printf '%q ' "$@" >> "$GH_STUB/argv.log"; echo >> "$GH_STUB/argv.log"
case "$1 $2" in
  "auth status") exit 0 ;;
  "api repos/liberation-data/packages/environments/publish") echo '{"name":"publish"}' ;;
  "secret set") if [ -e "$GH_STUB/fail-secret" ]; then cat > /dev/null; exit 1; fi; cat > "$GH_STUB/secret-$3" ;;
  "variable set") : ;;
  *) echo "stub gh: unexpected $*" >&2; exit 1 ;;
esac
EOF
chmod +x "$work/bin/gh"

pass='correct horse battery staple'
run_script() {
  env -i HOME="$work/home" PATH="$work/bin:/usr/local/bin:/usr/bin:/bin" TMPDIR="$work/tmp" GH_STUB="$work/gh" \
    LANG=C.UTF-8 bash "$work/repo/scripts/new-signing-key.sh" "$@"
}

fails=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi; }

printf '%s\n' "$pass" | run_script --backup-dir "$work/backup" > "$work/out.txt" 2> "$work/err.txt" && rc=0 || rc=$?
fpr=$(sed -n 's/^Fingerprint: //p' "$work/out.txt")
check "the script succeeds" '[ "$rc" = 0 ]'
check "it prints a 40-hex fingerprint" '[[ "$fpr" =~ ^[0-9A-F]{40}$ ]]'
check "the private key reached gh secret set on stdin" 'grep -q "BEGIN PGP PRIVATE KEY BLOCK" "$work/gh/secret-PACKAGES_SIGNING_KEY"'
check "the key gh got is the fingerprint's" 'gpg --batch --with-colons --import-options show-only --import "$work/gh/secret-PACKAGES_SIGNING_KEY" 2>/dev/null | grep -q "^fpr:*$fpr:"'
check "gh was told the environment and repository" 'grep -q "secret set PACKAGES_SIGNING_KEY --env publish -R liberation-data/packages" "$work/gh/argv.log"'
check "the fingerprint variable was set at repository level" 'grep -q "variable set PACKAGES_SIGNING_FINGERPRINT -R liberation-data/packages --body $fpr" "$work/gh/argv.log"'
check "no key material or passphrase on any gh command line" '! grep -q -e "PRIVATE" -e "BEGIN PGP" -e "horse" "$work/gh/argv.log"'
check "no key material or passphrase in the output" '! grep -q -e "PRIVATE" -e "BEGIN PGP" -e "horse" "$work/out.txt" "$work/err.txt"'
check "the public key is written, and only the public key" 'grep -q "BEGIN PGP PUBLIC KEY BLOCK" "$work/repo/keys/liberation-data.asc" && ! grep -q PRIVATE "$work/repo/keys/liberation-data.asc"'
check "the public key is the fingerprint's" 'gpg --batch --with-colons --import-options show-only --import "$work/repo/keys/liberation-data.asc" 2>/dev/null | grep -q "^fpr:*$fpr:"'
check "the key is RSA 4096, certify+sign, with no expiry" 'gpg --batch --with-colons --import-options show-only --import "$work/repo/keys/liberation-data.asc" 2>/dev/null | awk -F: '"'"'$1=="pub" && $3==4096 && $4==1 && $7=="" && $12 ~ /s/ && $12 ~ /c/ {ok=1} END {exit !ok}'"'"''
check "the key backup decrypts to the private key" 'gpg --batch --pinentry-mode loopback --passphrase-fd 3 --decrypt "$work/backup/liberation-data-packages-$fpr.secret.asc.gpg" 3< <(printf "%s\n" "$pass") 2>/dev/null | grep -q "BEGIN PGP PRIVATE KEY BLOCK"'
check "the revocation backup decrypts to a revocation certificate" 'gpg --batch --pinentry-mode loopback --passphrase-fd 3 --decrypt "$work/backup/liberation-data-packages-$fpr.revoke.asc.gpg" 3< <(printf "%s\n" "$pass") 2>/dev/null | grep -q "revocation certificate"'
check "the temporary GNUPGHOME is gone" '[ -z "$(ls -A "$work/tmp")" ]'
check "nothing written to HOME" '[ -z "$(ls -A "$work/home")" ]'

printf '%s\n' "$pass" | run_script --backup-dir "$work/backup" > "$work/out2.txt" 2>&1 && rc2=0 || rc2=$?
check "a second run refuses (keys/ has a key)" '[ "$rc2" != 0 ] && grep -q "exists already" "$work/out2.txt"'
mv "$work/repo/keys/liberation-data.asc" "$work/first-public-key.asc"
mkdir -p "$work/repo/inside"
printf '%s\n' "$pass" | run_script --backup-dir "$work/repo/inside" > "$work/out3.txt" 2>&1 && rc3=0 || rc3=$?
check "a backup folder inside the repository is refused" '[ "$rc3" != 0 ] && grep -q "outside this repository" "$work/out3.txt"'
printf 'short\n' | run_script --backup-dir "$work/backup" > "$work/out4.txt" 2>&1 && rc4=0 || rc4=$?
check "a short passphrase is refused before any key is made" '[ "$rc4" != 0 ] && grep -q "12 characters" "$work/out4.txt" && [ "$(grep -c "secret set" "$work/gh/argv.log")" = 1 ]'
env -i HOME="$work/home" PATH="$work/bin:/usr/local/bin:/usr/bin:/bin" TMPDIR="$work/tmp" GH_STUB="$work/gh" \
  PACKAGES_REPO=liberation-data/elsewhere LANG=C.UTF-8 bash "$work/repo/scripts/new-signing-key.sh" \
  --backup-dir "$work/backup" < <(printf '%s\n' "$pass") > "$work/out5.txt" 2>&1 && rc5=0 || rc5=$?
check "a repository without a publish environment is refused before any key is made" '[ "$rc5" != 0 ] && grep -q "no .publish. environment" "$work/out5.txt" && [ "$(grep -c "secret set" "$work/gh/argv.log")" = 1 ]'
printf '' | run_script --backup-dir "$work/backup" > "$work/out7.txt" 2>&1 && rc7=0 || rc7=$?
check "no passphrase on stdin is refused, saying why" '[ "$rc7" != 0 ] && grep -q "12 characters" "$work/out7.txt"'
# A failure after the key is made (gh secret set fails): the trap still wipes the temporary GNUPGHOME, and no public
# key is written for a key that isn't in CI. The passphrase comes with no line break after it, and is still read.
mkdir -p "$work/backup-fail"
touch "$work/gh/fail-secret"
printf '%s' "$pass" | run_script --backup-dir "$work/backup-fail" > "$work/out8.txt" 2>&1 && rc8=0 || rc8=$?
rm "$work/gh/fail-secret"
fpr8=$(sed -n 's/^.*liberation-data-packages-\([0-9A-F]\{40\}\)\.secret.*$/\1/p' <(ls "$work/backup-fail"))
check "a passphrase with no line break after it is read" '[ -n "$fpr8" ] && gpg --batch --pinentry-mode loopback --passphrase-fd 3 --decrypt "$work/backup-fail/liberation-data-packages-$fpr8.secret.asc.gpg" 3< <(printf "%s\n" "$pass") 2>/dev/null | grep -q "BEGIN PGP PRIVATE KEY BLOCK"'
check "a failed gh secret set fails the run" '[ "$rc8" != 0 ]'
check "after a failure past key creation, no temporary GNUPGHOME is left" '[ -z "$(ls -A "$work/tmp")" ]'
check "after a failure past key creation, no public key is written" '[ ! -e "$work/repo/keys/liberation-data.asc" ]'
check "after a failure past key creation, no key material in the output" '! grep -q -e "PRIVATE" -e "BEGIN PGP" -e "horse" "$work/out8.txt"'
# A backup that doesn't decrypt (a gpg whose --decrypt fails, ahead on PATH): the key never reaches CI.
real_gpg=$(command -v gpg)
mkdir -p "$work/bin-nodecrypt" "$work/backup-nodecrypt"
printf '#!/usr/bin/env bash\nfor a; do [ "$a" != --decrypt ] || exit 2; done\nexec %q "$@"\n' "$real_gpg" \
  > "$work/bin-nodecrypt/gpg"
chmod +x "$work/bin-nodecrypt/gpg"
printf '%s\n' "$pass" | env -i HOME="$work/home" PATH="$work/bin-nodecrypt:$work/bin:/usr/local/bin:/usr/bin:/bin" \
  TMPDIR="$work/tmp" GH_STUB="$work/gh" LANG=C.UTF-8 bash "$work/repo/scripts/new-signing-key.sh" \
  --backup-dir "$work/backup-nodecrypt" > "$work/out9.txt" 2>&1 && rc9=0 || rc9=$?
check "a backup that doesn't decrypt stops the run before gh secret set" '[ "$rc9" != 0 ] && grep -q "doesn.t decrypt: nothing was set in CI" "$work/out9.txt" && [ "$(grep -c "secret set" "$work/gh/argv.log")" = 2 ]'
check "after a backup that doesn't decrypt, no temporary GNUPGHOME and no public key" '[ -z "$(ls -A "$work/tmp")" ] && [ ! -e "$work/repo/keys/liberation-data.asc" ]'
run_script --help > "$work/help.txt" 2>&1
check "--help prints the header and no code" 'grep -q "^# Needs gpg" "$work/help.txt" && ! grep -q -e "^set " -e "^repo=" "$work/help.txt"'
check "no temporary GNUPGHOME is left by the refused runs" '[ -z "$(ls -A "$work/tmp")" ]'

# At a terminal (a pty, from Python), the passphrase is kept exactly as typed, spaces at its ends included.
spaced='  spaced passphrase here  '
mkdir -p "$work/backup-tty"
printf '%s\n%s\n' "$spaced" "$spaced" | python3 -I -c '
import os, pty, sys
pid, fd = pty.fork()
if pid == 0:
    os.execvp(sys.argv[1], sys.argv[1:])
os.write(fd, sys.stdin.buffer.read())
while True:
    try:
        b = os.read(fd, 4096)
    except OSError:
        break
    if not b:
        break
    sys.stdout.buffer.write(b)
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))' \
  env -i HOME="$work/home" PATH="$work/bin:/usr/local/bin:/usr/bin:/bin" TMPDIR="$work/tmp" GH_STUB="$work/gh" \
  LANG=C.UTF-8 bash "$work/repo/scripts/new-signing-key.sh" --backup-dir "$work/backup-tty" > "$work/out6.txt" 2>&1 \
  && rc6=0 || rc6=$?
fpr6=$(sed -n 's/^Fingerprint: //p' "$work/out6.txt" | tr -d '\r')
check "at a terminal, the backup decrypts with the passphrase as typed" '[ "$rc6" = 0 ] && gpg --batch --pinentry-mode loopback --passphrase-fd 3 --decrypt "$work/backup-tty/liberation-data-packages-$fpr6.secret.asc.gpg" 3< <(printf "%s\n" "$spaced") 2>/dev/null | grep -q "BEGIN PGP PRIVATE KEY BLOCK"'

# No gpg daemon (agent, keyboxd) outlives its home: the script's temporary ones, nor this test's own once stopped.
stop_agent
no_daemons() {
  local _
  for _ in $(seq 50); do pgrep -f -- "--homedir $work/" >/dev/null || return 0; sleep 0.1; done
  return 1
}
check "no gpg daemon is left running for any home in the work folder" 'no_daemons'

if [ "$fails" = 0 ]; then echo "All signing-key checks passed."; else echo "$fails check(s) failed"; exit 1; fi
