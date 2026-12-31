#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline host gates. Never open release directories, contact devices, or build firmware."""
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', GIT_OPTIONAL_LOCKS='0')
env.pop('ZWRT_OTA_TEST_RELEASE', None)


def diff_base():
    for ref in ('302abdb480', 'HEAD'):
        if subprocess.run(['git', 'rev-parse', '--verify', '--quiet', ref + '^{commit}'],
                          cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            return ref
    return 'HEAD'


def changed_paths():
    # Works before commit as well as on the resulting feature branch.
    base = diff_base()
    paths = set()
    for args in (['diff', '--name-only', '--diff-filter=ACMR', '-z', base, '--'],
                 ['ls-files', '--others', '--exclude-standard', '-z']):
        files = subprocess.check_output(['git', *args], cwd=ROOT, env=env)
        paths.update(Path(os.fsdecode(p)) for p in files.split(b'\0') if p)
    return sorted(paths)


def host_tool(name):
    return shutil.which(name) or next(
        (str(p) for p in ROOT.glob(f'staging_dir/host*/bin/{name}')
         if p.is_file() and os.access(p, os.X_OK)), None)


def main():
    failed = []
    ran = 0

    def run(*args):
        nonlocal ran
        cmd = [str(a) for a in args]
        print('$', shlex.join(cmd), flush=True)
        try:
            code = subprocess.run(cmd, cwd=ROOT, env=env).returncode
        except OSError as exc:
            print(exc, file=sys.stderr)
            code = 127
        ran += 1
        print('exit=', code, sep='', flush=True)
        if code:
            failed.append(shlex.join(cmd))

    py = (sys.executable, '-B')
    for suite in ('ota', 'release', 'pon', 'accel', 'fault-injection', 'dataplane',
                  'ksmbd', 'ui', 'woe', 'wifi7', 'ferroos'):
        pattern = '*.py' if suite == 'wifi7' else 'test*.py'
        run(*py, '-m', 'unittest', 'discover', '-s', 'tests/' + suite, '-p', pattern, '-v')
    run(*py, 'tools/g100s-17n3/verify-ferro40-gates.py', '--require-dist')
    for path in ('pon/verify.py', 'dataplane/replay.py'):
        run(*py, 'tests/' + path)
    # Parser/evaluator only: no remote runners, packets or live optical link.
    run(*py, 'tests/dataplane/verify_751_transport_matrix.py', '--self-test')
    uci = host_tool('uci')
    if uci:
        run(*py, 'tests/wifi7/mlo.py', '--uci', uci)
    else:
        print('SKIP tests/wifi7/mlo.py: no offline host UCI; run --build-uci in CI')
        # mlo.py normally chains this Rust-backed suite. It needs no host UCI.
        run(*py, 'tests/wifi7/defaults.py')
    run('node', '--test', 'tests/ferroos/test_ferro_web.mjs')
    run('node', '--test', 'tests/ui/iptv-links.mjs')
    for path in ('home/test_zte_home.js', 'accel/test_home_apps.js', 'accel/pon_runtime.js',
                 'accel/test_view.js', 'pon/pages.cjs', 'pon/olt_ui.cjs',
                 'ui/test_global_theme.js', 'ui/test_simplified_pages.cjs', 'ui/luci-iptv-links.cjs',
                 'wifi7/ui.js', 'wifi7/roam_ui.js'):
        run('node', 'tests/' + path)
    run('clang', '-std=c11', '-fsyntax-only', '-x', 'c', 'package/zte/zte-pon-tools/src/zte_pon_shm.h')
    cargo = host_tool('cargo')
    if cargo:
        run(cargo, 'test', '--manifest-path', 'package/zte/ferro-kcore/Cargo.toml',
            '--workspace', '--offline', '--locked',
            '--target-dir', '/tmp/ferro-kcore-target')
    else:
        print('SKIP ferro-kcore cargo tests: no offline host cargo')
    ucode = host_tool('ucode')
    for rel in changed_paths():
        p = ROOT / rel
        if p.is_symlink() or not p.is_file():
            continue
        with p.open('rb') as f:
            first = f.readline(256)
        path = rel.as_posix()
        if re.search(br'^#!.*\bucode\b', first):
            if not ucode:
                print(f'SKIP {rel}: no offline host ucode')
                continue
            # Syntax only: imports live on the target, not on the build host.
            imports = re.findall(r"""\bfrom\s+['"]([\w./-]+)['"]""", p.read_text())
            run(ucode, '-c' + ','.join('dynlink=' + m for m in imports), '-o', os.devnull, rel)
        elif re.search(br'^#!.*\bbash\b', first):
            run('bash', '-n', rel)
        elif (re.search(br'^#!.*\bsh\b', first) or p.suffix in ('.sh', '.init')
              or any(s in path for s in ('/lib/upgrade/', '/lib/preinit/', '/etc/hotplug.d/',
                                         '/etc/init.d/', '/etc/uci-defaults/'))):
            run('sh', '-n', rel)
    run('git', 'diff', '--check', diff_base(), '--')
    print(f'Host checks: {ran} commands, {len(failed)} failed', flush=True)
    for item in failed:
        print('FAILED:', item)
    return int(bool(failed))


if __name__ == '__main__':
    raise SystemExit(main())
