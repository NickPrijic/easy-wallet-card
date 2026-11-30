#!/usr/bin/env bash
# mutation_check.sh - Easy Wallet Card: prove the tests catch the old behaviour.
# Copies the repo to a temp dir, re-introduces each old bug (a one-line edit, or a whole file restored from the
# last commit before the fix), and expects the matching tests to FAIL.
set -euo pipefail
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
T=$(mktemp -d); trap 'rm -rf -- "$T"' EXIT
status=0
LIMIT=(); if command -v timeout >/dev/null 2>&1; then LIMIT=(timeout 300); fi  # a mutant that hangs counts as killed
setup() {
  rm -rf "$T/m"; mkdir "$T/m"
  cp -a "$REPO"/.gitignore "$REPO"/finish.sh "$REPO"/makepass.py "$REPO"/verifypass.py "$REPO"/fetch-apple-certs.sh "$REPO"/cards "$REPO"/tests "$T/m/"
}
run_tests() {  # run_tests NAME TEST...
  local name=$1 t; shift
  for t in "$@"; do
    if (cd "$T/m" && ${LIMIT[@]+"${LIMIT[@]}"} python3 -B -m unittest discover -s tests -k "$t" >"$T/log" 2>&1); then
      echo "MUTANT SURVIVED: $name ($t passed against the old behaviour)"; status=1
    else
      echo "mutant killed: $name -> $t FAILED as expected: $(grep -m1 -E 'AssertionError|Error:' "$T/log" | cut -c1-200)"
    fi
  done
}
oldfile() {  # oldfile NAME FILE GIT-REV TEST...: FILE as it was at GIT-REV, everything else current
  local name=$1 file=$2 rev=$3; shift 3
  setup
  git -C "$REPO" show "$rev:$file" >"$T/m/$file" || { echo "cannot read $rev:$file (no git history?)"; status=1; return; }
  run_tests "$name" "$@"
}
mutant() {  # mutant NAME FILE PYTHON-REPLACE-OLD PYTHON-REPLACE-NEW TEST...
  local name=$1 file=$2 old=$3 new=$4; shift 4
  setup
  python3 - "$T/m/$file" "$old" "$new" <<'PY'
import sys
p, old, new = sys.argv[1:]
s = open(p).read()
assert old in s, f"mutation anchor not found in {p}"
open(p, "w").write(s.replace(old, new))
PY
  run_tests "$name" "$@"
}
mutant "old 9> lock file" finish.sh 'exec 9<"$OUTDIR"' 'exec 9>"$OUTDIR/.lock"' \
  test_lock_symlink_to_outside_file_untouched test_lock_symlink_to_missing_path_creates_nothing
mutant "old 9>> lock file" finish.sh 'exec 9<"$OUTDIR"' 'exec 9>>"$OUTDIR/.lock"' \
  test_lock_symlink_to_missing_path_creates_nothing
mutant "--no-chain exits 0" verifypass.py '(3 if (a.no_chain or a.test_unpinned_chain) else 0)' \
  '(3 if a.test_unpinned_chain else 0)' test_no_chain_exits_3
mutant "cards/ not ignored" .gitignore $'cards/*\n' '' test_gitignore_keeps_private_files_out
mutant "temp dirs not ignored" .gitignore $'.makepass-*/\n' '' test_gitignore_keeps_private_files_out
mutant "CSR/crt/der/pfx not ignored" .gitignore \
  $'*.[cC][eE][rR][tT][sS][iI][gG][nN][iI][nN][gG][rR][eE][qQ][uU][eE][sS][tT]\n' '' test_gitignore_keeps_private_files_out
mutant "--test-unpinned-chain exits 0" verifypass.py '(3 if (a.no_chain or a.test_unpinned_chain) else 0)' \
  '(3 if a.no_chain else 0)' test_unpinned_verify_is_never_plain_ok
mutant "test build installed at --out" finish.sh 'TARGET=${OUT%.pkpass}.TEST-UNPINNED.pkpass ;;' 'TARGET=$OUT ;;' \
  test_finish_unpinned_never_installed_at_out
mutant "finish key check follows symlinks" finish.sh \
  $'[ ! -L "$KEY" ] || die "$KEY is a symlink; it must be the real key file"\npython3 -c \'import os,stat,sys; st=os.lstat(sys.argv[1]); sys.exit(0 if stat.S_ISREG(st.st_mode) and not st.st_mode & 0o077 else 1)\'' \
  $'python3 -c \'import os,sys; sys.exit(1 if os.stat(sys.argv[1]).st_mode & 0o077 else 0)\'' \
  test_finish_refuses_symlinked_key
mutant "makepass key open follows symlinks" makepass.py \
  'os.O_RDONLY | os.O_NOFOLLOW | os.O_NOCTTY | os.O_NONBLOCK' 'os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK' \
  test_makepass_refuses_symlinked_key
mutant "dash paths passed through" finish.sh $'-*) printf \'./%s\' "$1" ;;' $'-*) printf \'%s\' "$1" ;;' \
  test_finish_leading_dash_paths
# NIC-59 (N2 symlinked key dir, N3 key reopened by path). PRE_N2N3 is the last commit before the fix.
PRE_N2N3=4cc6c52
# (finish.sh imports makepass.open_key, so the finish tests are checked against one-line makepass mutants below.)
oldfile "makepass before N2/N3" makepass.py "$PRE_N2N3" \
  test_makepass_refuses_symlinked_key_dir test_makepass_signs_with_opened_fd_when_key_swapped_mid_run
oldfile "finish.sh before N2/N3" finish.sh "$PRE_N2N3" \
  test_finish_refuses_symlinked_key_dir test_openssl_never_gets_the_key_path
mutant "symlinked key dir followed" makepass.py \
  $'                if not _system_link(st):\n                    raise KeyRefused(' $'                if False:\n                    raise KeyRefused(' \
  test_makepass_refuses_symlinked_key_dir test_finish_refuses_symlinked_key_dir
mutant "openssl signs with the key path" makepass.py \
  '"-inkey", key_arg(kfd),' '"-inkey", a.key,' \
  test_makepass_signs_with_opened_fd_when_key_swapped_mid_run test_finish_signs_with_opened_fd_when_key_swapped_mid_run \
  test_openssl_never_gets_the_key_path
mutant "pubkey match reopens the key by path" makepass.py \
  '"-in", key_arg(kfd), "-pubout"' '"-in", a.key, "-pubout"' test_openssl_never_gets_the_key_path
mutant "fd mode check dropped" makepass.py \
  $'    st = os.fstat(kfd)\n    if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077:' \
  $'    st = os.fstat(kfd)\n    if False:' test_makepass_rejects_group_readable_key
# NIC-61 example cards: allowlist fake-data guards
mutant "example with a non-fictional phone" cards/examples/business-card.json '"555-0100"' '"555-2368"' \
  test_examples_hold_only_fake_data
mutant "example with a letter-prefixed ID" cards/examples/loyalty-card.json '"EXAMPLE00000001"' '"ABC123456789"' \
  test_examples_hold_only_fake_data
mutant "example with a non-example URL" cards/examples/loyalty-card.json 'https://example.com/rewards' 'https://acme-corp.com/rewards' \
  test_examples_hold_only_fake_data
mutant "example with a real Wi-Fi password" cards/examples/wifi-guest-card.json \
  'WIFI:T:WPA;S:ExampleGuest;P:not-a-real-password;;' 'WIFI:T:WPA;S:ExampleGuest;P:s3cret-real;;' \
  test_examples_hold_only_fake_data
mutant "medical disclaimer dropped" cards/examples/medical-card.json 'This is not a medical record and not medical advice.' 'Keep this current.' \
  test_examples_hold_only_fake_data
mutant "barcode message carries a real phone" cards/examples/business-card.json \
  '"message": "https://example.com/studio"' '"message": "555-2368"' \
  test_examples_hold_only_fake_data
# NIC-62 key handling (Murphy rebuild-2 survivors)
mutant "dir opens without O_NOFOLLOW" makepass.py \
  'os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd' 'os.O_RDONLY | os.O_DIRECTORY, dir_fd=cur_fd' \
  test_directory_swapped_for_symlink_after_lstat_is_refused
mutant "directory fds not closed" makepass.py $'        for d in dir_fds:\n            try:\n                os.close(d)' \
  $'        for d in dir_fds:\n            try:\n                pass' test_open_key_closes_directory_fds
mutant "system link ignores euid" makepass.py 'return st.st_uid == 0 and os.geteuid() != 0' 'return st.st_uid == 0' \
  test_system_link_rule
mutant "pubkey compare dropped" makepass.py \
  'if hashlib.sha256(a_pub).digest() != hashlib.sha256(b_pub).digest():' 'if False:' \
  test_makepass_mismatched_key_never_signs
oldfile "system link handed to the kernel (pre NIC-62)" makepass.py 3c4f2af test_system_link_target_is_walked \
  test_open_key_refuses_trailing_slash test_key_owned_by_another_uid_refused test_key_directory_must_be_ours
mutant "trailing slash stripped" makepass.py $'    if path.endswith("/"):\n        raise' $'    if False:\n        raise' \
  test_open_key_refuses_trailing_slash
mutant "key owner not checked on the fd" makepass.py \
  $'    if st.st_uid != euid:\n        os.close(kfd)' $'    if False:\n        os.close(kfd)' test_key_owned_by_another_uid_refused
mutant "pre-check key owner not checked" makepass.py \
  $'            if st.st_uid != euid:\n                raise' $'            if False:\n                raise' \
  test_key_owned_by_another_uid_refused
mutant "key directory owner not checked" makepass.py 'if os.fstat(cur_fd).st_uid != euid:' 'if False:' \
  test_key_directory_must_be_ours
mutant "other users' directories allowed" makepass.py 'if st.st_uid not in (0, euid):' 'if False:' \
  test_parent_directories_owned_by_root_or_us
mutant "system link loop not bounded" makepass.py 'if links > MAX_LINKS:' 'if False:' test_system_link_loop_is_bounded
mutant "pre-check mode test dropped" makepass.py \
  $'            if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077:\n                raise' \
  $'            if False:\n                raise' test_precheck_refuses_group_readable_key
mutant "O_NONBLOCK kept" makepass.py '    fcntl.fcntl(kfd, fcntl.F_SETFL, flags & ~os.O_NONBLOCK)' '    pass' \
  test_open_key_returns_blocking_fd
mutant "key fd not closed on fstat refusal" makepass.py \
  $'        os.close(kfd)\n        raise KeyRefused(\n            f"key file {path} must be a regular file' \
  $'        raise KeyRefused(\n            f"key file {path} must be a regular file' test_open_key_closes_key_fd_when_refused
mutant "fstat replaced by stat(path)" makepass.py '    st = os.fstat(kfd)' '    st = os.stat(path)' \
  test_open_key_checks_the_opened_file_not_the_path
mutant "makepass allow_abbrev=True" makepass.py 'ArgumentParser(allow_abbrev=False, description="Easy Wallet Card: build' \
  'ArgumentParser(allow_abbrev=True, description="Easy Wallet Card: build' test_makepass_abbreviated_flag_rejected
# finish.sh install gate and signals
mutant "finish installs on any verify exit" finish.sh '[ "$rc" = "$want" ] || die' '[ "$rc" = "$rc" ] || die' \
  test_finish_installs_only_on_the_wanted_verify_exit
mutant "finish ignores the verify exit code" finish.sh '  ${VERIFY_EXTRA[@]+"${VERIFY_EXTRA[@]}"} || rc=$?' \
  '  ${VERIFY_EXTRA[@]+"${VERIFY_EXTRA[@]}"} || true' test_finish_installs_only_on_the_wanted_verify_exit
mutant "pinned finish accepts verify exit 3" finish.sh 'then want=3; else want=0; fi' 'then want=3; else want=3; fi' \
  test_finish_installs_only_on_the_wanted_verify_exit
mutant "HUP trap removed" finish.sh "trap 'exit 129' HUP; " '' test_finish_signal_exit_codes
# verifypass trust: the env strip and -no-CA* flags back each other up, so only dropping both is observable here
mutant "verifypass trusts env and system stores" verifypass.py \
  $'NO_DEFAULT_TRUST = ["-no-CApath", "-no-CAfile", "-no-CAstore"]\nMAX_ENTRIES = 64\nMAX_UNCOMPRESSED = 32 * 1024 * 1024  # zip-bomb cap for the whole archive\n# openssl must not pick up trust anchors from the environment\nENV = {k: v for k, v in os.environ.items() if k not in ("SSL_CERT_DIR", "SSL_CERT_FILE")}' \
  $'NO_DEFAULT_TRUST = []\nMAX_ENTRIES = 64\nMAX_UNCOMPRESSED = 32 * 1024 * 1024\nENV = dict(os.environ)' \
  test_hashed_env_cert_dir_ignored
# verifypass untrusted archives
mutant "extract after a failed flat check" verifypass.py $'            if not ok_all:\n                raise Stop()\n' '' \
  test_non_flat_archive_not_extracted test_oversized_archive_not_extracted
mutant "no uncompressed-size cap" verifypass.py 'check(total <= MAX_UNCOMPRESSED,' 'check(True,' \
  test_oversized_archive_not_extracted
# OpenSSL 3 requirement
mutant "any openssl accepted" makepass.py 'if m and int(m.group(1)) >= 3:' 'if True:' \
  test_version_strings test_tools_refuse_old_or_libressl
mutant "OpenSSL 1.x accepted" makepass.py 'if m and int(m.group(1)) >= 3:' 'if m and int(m.group(1)) >= 1:' \
  test_version_strings test_tools_refuse_old_or_libressl
mutant "verifypass skips the OpenSSL check" verifypass.py $'    if err:\n        sys.exit(f"verifypass: error: {err}")' '' \
  test_tools_refuse_old_or_libressl
mutant "finish skips the OpenSSL check" finish.sh 'if e: print(e); sys.exit(1)' 'pass' test_tools_refuse_old_or_libressl
# fetch-apple-certs.sh: hash before chmod
oldfile "fetch chmods before the SHA-256 check (pre NIC-62)" fetch-apple-certs.sh 3c4f2af \
  test_wrong_existing_file_is_not_chmodded_or_accepted
mutant "fetch keeps a wrong download" fetch-apple-certs.sh $'      rm -f -- "$f.part"\n      echo' $'      mv -f -- "$f.part" "$f"\n      echo' \
  test_wrong_download_leaves_nothing
# .gitignore case variants
mutant "*.key case-sensitive" .gitignore $'*.[kK][eE][yY]\n' $'*.key\n' test_gitignore_keeps_private_files_out
mutant "*.p12 case-sensitive" .gitignore $'*.[pP]12\n' $'*.p12\n' test_gitignore_keeps_private_files_out
mutant "*.pkpass case-sensitive" .gitignore $'*.[pP][kK][pP][aA][sS][sS]\n' $'*.pkpass\n' test_gitignore_keeps_private_files_out
mutant "*.mobileprovision not ignored" .gitignore $'*.[mM][oO][bB][iI][lL][eE][pP][rR][oO][vV][iI][sS][iI][oO][nN]\n' '' \
  test_gitignore_keeps_private_files_out
mutant "*.p8 not ignored" .gitignore $'*.[pP]8\n' '' test_gitignore_keeps_private_files_out
# fake-data guard: altered example cards
mutant "example with a 5-digit ID" cards/examples/loyalty-card.json '"value": "EXAMPLE00000001"' '"value": "48213"' \
  test_examples_hold_only_fake_data
mutant "example pet with another name" cards/examples/pet-card.json '"value": "Pickles"' '"value": "Rufus"' \
  test_examples_hold_only_fake_data
mutant "example altText with a name" cards/examples/business-card.json '"altText": "example.com/studio"' \
  '"altText": "Tavor Quillenby"' test_examples_hold_only_fake_data
mutant "example _comment with a name" cards/examples/medical-card.json \
  '"_comment": "SAMPLE emergency medical info card with fake data.' '"_comment": "Card for Tavor Quillenby.' \
  test_examples_hold_only_fake_data
mutant "example with a new top-level field" cards/examples/loyalty-card.json '"logoText": "Rewards",' \
  '"logoText": "Rewards", "memberAddress": "12 Quill Lane",' test_examples_hold_only_fake_data
mutant "example with a nested attributedValue" cards/examples/business-card.json '"value": "alex@example.com"' \
  '"value": "alex@example.com", "attributedValue": "Tavor Quillenby"' test_examples_hold_only_fake_data
mutant "sample with a real-looking phone" cards/sample-card.json '"value": "Individual"' '"value": "+44 20 7946 0000"' \
  test_sample_card_holds_only_fake_data
exit $status
