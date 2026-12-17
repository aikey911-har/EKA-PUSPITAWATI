#!/usr/bin/env python3
"""Read-only, production-aware diagnostic scanner for EKA-PUSPITAWATI CMYK V5.2 LITE.
Findings are heuristics for human review, not proof of defects.
"""
from __future__ import annotations
import argparse, csv, hashlib, json, re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

SKIP_DIRS = {'.git', '.gradle', 'build', '.idea', '.kotlin', 'node_modules'}
TEXT_EXTS = {'.kt', '.kts', '.java', '.xml', '.gradle', '.properties', '.pro', '.md', '.yml', '.yaml', '.json', '.cpp', '.h', '.c'}
TEST_MARKERS = {'test', 'androidtest', 'tests', 'fixtures', 'mock'}
issues: list[dict] = []
checks: list[dict] = []


def add_check(name: str, status: str, detail: str) -> None:
    checks.append({'check': name, 'status': status, 'detail': detail})


def is_test_path(rel: str) -> bool:
    parts = {p.lower() for p in Path(rel).parts}
    return bool(parts & TEST_MARKERS) or '/test/' in ('/' + rel.lower() + '/') or '/androidtest/' in ('/' + rel.lower() + '/')


def add_issue(severity: str, category: str, rel: str, line: int, code: str, detail: str, recommendation: str, scope: str) -> None:
    key = f'{scope}|{category}|{rel}|{line}|{code}'
    ident = 'APK-' + hashlib.sha256(key.encode()).hexdigest()[:10].upper()
    issues.append({'id': ident, 'severity': severity, 'scope': scope, 'category': category,
                   'file': rel, 'line': line, 'code': code, 'detail': detail,
                   'recommendation': recommendation, 'status': 'NEEDS_REVIEW'})


def iter_files(root: Path):
    for p in root.rglob('*'):
        if not p.is_file() or any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.suffix.lower() in TEXT_EXTS:
            yield p


def scan(root: Path):
    files = sorted(iter_files(root))
    add_check('SOURCE_FILES', 'PASS' if files else 'FAIL', f'{len(files)} berkas teks sumber diperiksa')
    production_patterns = [
        ('MEDIUM', 'CRASH_RISK', re.compile(r'!!'), 'Operator non-null (!!) berpotensi memicu NullPointerException pada jalur ini.', 'Periksa apakah nilai dapat null pada runtime; gunakan validasi atau null-safe handling bila sesuai.'),
        ('MEDIUM', 'ASYNC_RISK', re.compile(r'GlobalScope\.(launch|async)'), 'GlobalScope dapat membuat pekerjaan melewati lifecycle pemilik.', 'Pertimbangkan lifecycleScope/viewModelScope atau scope terkelola.'),
        ('MEDIUM', 'THREAD_RISK', re.compile(r'\bThread\s*\('), 'Pembuatan Thread manual perlu ditinjau untuk lifecycle dan penutupan.', 'Pastikan thread dibatalkan/ditutup dan error ditangani; pertimbangkan Executor/coroutine terkelola.'),
        ('MEDIUM', 'BITMAP_RISK', re.compile(r'BitmapFactory\.decode(File|Stream|ByteArray)'), 'Decode bitmap dapat mengalokasikan memori besar.', 'Periksa batas dimensi, sampling, orientasi EXIF, dan ownership/recycle bitmap.'),
    ]
    secret_rx = re.compile(r'''(?i)\b(api[_-]?key|client[_-]?secret|access[_-]?token|password)\b\s*[:=]\s*["']([^"']{8,})["']''')
    placeholder_rx = re.compile(r'(?i)(example|sample|dummy|placeholder|test|fake|9999|xxxx|changeme|your[_ -]?(key|token|password))')
    counts = Counter()
    for p in files:
        rel = p.relative_to(root).as_posix()
        test_scope = is_test_path(rel)
        scope = 'TEST' if test_scope else 'PRODUCTION'
        try:
            lines = p.read_text(encoding='utf-8', errors='replace').splitlines()
        except Exception as exc:
            add_issue('LOW', 'READ_ERROR', rel, 0, 'FILE_READ', str(exc), 'Periksa encoding dan akses berkas.', scope)
            continue
        for number, line in enumerate(lines, 1):
            # Skip obvious comments to reduce noisy pattern hits. This is heuristic, not a full parser.
            stripped = line.strip()
            if stripped.startswith(('//', '*', '/*', '#', '<!--')):
                continue
            for severity, category, rx, detail, recommendation in production_patterns:
                if rx.search(line):
                    if test_scope:
                        sev = 'INFO'
                        detail = 'Pola ditemukan di kode pengujian; tidak dihitung sebagai risiko runtime produksi. ' + detail
                    else:
                        sev = severity
                    add_issue(sev, category, rel, number, stripped[:180], detail, recommendation, scope)
                    counts[f'{scope}:{category}'] += 1
            secret_match = secret_rx.search(line)
            if secret_match:
                value = secret_match.group(2)
                if test_scope or placeholder_rx.search(value):
                    add_issue('INFO', 'TEST_FIXTURE_OR_PLACEHOLDER', rel, number, stripped[:180],
                              'String mirip kredensial berada di test/fixture atau tampak seperti placeholder; bukan bukti rahasia aktif.',
                              'Pastikan nilainya hanya data simulasi dan bukan kredensial yang dapat digunakan.', scope)
                else:
                    add_issue('HIGH', 'POSSIBLE_HARDCODED_SECRET', rel, number, stripped[:180],
                              'Kemungkinan nilai kredensial tertulis langsung pada source produksi; perlu verifikasi manual.',
                              'Pastikan bukan contoh. Jika kredensial aktif, pindahkan ke secret manager/backend dan rotasi.', scope)
                counts[f'{scope}:SECRET_PATTERN'] += 1
            if re.search(r'\b(TODO|FIXME|XXX)\b', line):
                add_issue('LOW' if not test_scope else 'INFO', 'MAINTENANCE', rel, number, stripped[:180],
                          'Penanda pekerjaan ditemukan; tidak otomatis berarti bug.',
                          'Tinjau relevansinya sebelum rilis.', scope)

    # Required project files and identity checks.
    for rel in ['settings.gradle.kts', 'app/build.gradle.kts', 'app/src/main/AndroidManifest.xml']:
        ok = (root / rel).is_file()
        add_check('REQUIRED:' + rel, 'PASS' if ok else 'FAIL', 'Ditemukan' if ok else 'Tidak ditemukan')
        if not ok:
            add_issue('CRITICAL', 'PROJECT_STRUCTURE', rel, 0, 'MISSING_REQUIRED_FILE',
                      'Berkas inti proyek tidak ditemukan.', 'Pastikan arsip source lengkap dan root proyek benar.', 'PRODUCTION')

    gradle = root / 'app/build.gradle.kts'
    if gradle.exists():
        txt = gradle.read_text(encoding='utf-8', errors='replace')
        for label, rx, expected in [
            ('NAMESPACE', r'namespace\s*=\s*["\']id\.desa\.ekapuspitawati["\']', 'id.desa.ekapuspitawati'),
            ('APPLICATION_ID', r'applicationId\s*=\s*["\']id\.desa\.ekapuspitawati["\']', 'id.desa.ekapuspitawati'),
        ]:
            found = bool(re.search(rx, txt))
            add_check(label, 'PASS' if found else 'FAIL', expected + (': terdeteksi' if found else ': tidak cocok/tidak terdeteksi'))
            if not found:
                add_issue('CRITICAL', 'IDENTITY', 'app/build.gradle.kts', 0, label,
                          'Identitas aplikasi tidak cocok dengan identitas yang harus dipertahankan.',
                          'Jangan mengganti applicationId/namespace; periksa konfigurasi proyek.', 'PRODUCTION')

    # Room version check across source files. Match Room @Database annotation specifically.
    room_hits = []
    for p in files:
        if p.suffix.lower() not in {'.kt', '.java'} or is_test_path(p.relative_to(root).as_posix()):
            continue
        txt = p.read_text(encoding='utf-8', errors='replace')
        if '@Database' in txt and re.search(r'\bversion\s*=\s*27\b', txt):
            room_hits.append(p.relative_to(root).as_posix())
    add_check('ROOM_DATABASE_VERSION_27', 'PASS' if room_hits else 'REVIEW',
              ('Versi 27 terdeteksi pada ' + ', '.join(room_hits[:3])) if room_hits else 'Deklarasi @Database version=27 tidak terverifikasi otomatis; periksa manual.')

    manifest = root / 'app/src/main/AndroidManifest.xml'
    if manifest.exists():
        m = manifest.read_text(encoding='utf-8', errors='replace')
        if 'android.permission.CAMERA' in m:
            add_check('CAMERA_PERMISSION', 'PASS', 'Permission CAMERA ditemukan pada manifest')
        else:
            add_issue('HIGH', 'CAMERA_CONFIG', 'app/src/main/AndroidManifest.xml', 0, 'CAMERA_PERMISSION_MISSING',
                      'Permission kamera tidak terlihat pada manifest.', 'Periksa permission manifest dan runtime request.', 'PRODUCTION')

    return files, counts


def write_reports(out: Path, root: Path, files, counts):
    out.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).isoformat()
    prod = [x for x in issues if x['scope'] == 'PRODUCTION']
    tests = [x for x in issues if x['scope'] == 'TEST']
    severity_counts = {s: sum(1 for x in prod if x['severity'] == s) for s in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']}
    test_counts = {s: sum(1 for x in tests if x['severity'] == s) for s in ['HIGH', 'MEDIUM', 'LOW', 'INFO']}
    summary = {
        'engine': 'GLOBAL APK DIAGNOSTIC & ERROR MAPPING ENGINE', 'version': '1.1',
        'project': 'EKA-PUSPITAWATI CMYK V5.2 LITE', 'generated_utc': now,
        'files_scanned': len(files), 'production_finding_count': len(prod), 'test_finding_count': len(tests),
        'severity_counts_production': severity_counts, 'severity_counts_test': test_counts,
        'checks': checks, 'issues': issues,
        'limitations': [
            'Temuan statis adalah indikasi berbasis pola, bukan bukti bug atau kerentanan.',
            'Kode test/fixture dilaporkan terpisah dan tidak dihitung sebagai risiko runtime produksi.',
            'Static scan tidak menggantikan unit test, Android Lint, build, atau pengujian perangkat fisik.',
            'Tidak ada kredensial yang diuji ke layanan eksternal; temuan secret perlu verifikasi manual.'
        ]
    }
    (out / 'diagnostic-report.json').write_text(json.dumps(summary, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    fields = ['id', 'severity', 'scope', 'category', 'file', 'line', 'code', 'detail', 'recommendation', 'status']
    with (out / 'diagnostic-findings.csv').open('w', newline='', encoding='utf-8-sig') as f:
        writer = csv.DictWriter(f, fieldnames=fields); writer.writeheader(); writer.writerows(issues)
    md = ['# GLOBAL APK DIAGNOSTIC REPORT v1.1', '', f'- Proyek: EKA-PUSPITAWATI CMYK V5.2 LITE', f'- Waktu UTC: {now}',
          f'- File sumber dipindai: {len(files)}', f'- Temuan kode produksi: {len(prod)}', f'- Temuan test/fixture (terpisah): {len(tests)}', '',
          '## Risiko kode produksi', '']
    md += [f'- {sev}: {num}' for sev, num in severity_counts.items()]
    md += ['', '## Temuan kode pengujian (bukan risiko runtime produksi)', '']
    md += [f'- {sev}: {num}' for sev, num in test_counts.items()]
    md += ['', '## Pemeriksaan konfigurasi', '', '| Pemeriksaan | Status | Detail |', '|---|---|---|']
    md += [f"| {c['check']} | {c['status']} | {c['detail'].replace('|', '/')} |" for c in checks]
    md += ['', '## Temuan produksi', '', '| ID | Risiko | Kategori | File:baris | Detail |', '|---|---|---|---|---|']
    md += [f"| {x['id']} | {x['severity']} | {x['category']} | {x['file']}:{x['line']} | {x['detail']} |" for x in prod]
    md += ['', '## Batasan audit', ''] + [f'- {x}' for x in summary['limitations']]
    (out / 'diagnostic-report.md').write_text('\n'.join(md) + '\n', encoding='utf-8')
    with (out / 'source-inventory.sha256').open('w', encoding='utf-8') as f:
        for p in files:
            f.write(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(root).as_posix()}\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--project', required=True)
    parser.add_argument('--out', default='diagnostic-output')
    args = parser.parse_args()
    root = Path(args.project).resolve(); out = Path(args.out).resolve()
    if not root.is_dir():
        raise SystemExit(f'Project directory tidak ditemukan: {root}')
    files, counts = scan(root)
    write_reports(out, root, files, counts)
    prod_count = sum(1 for x in issues if x['scope'] == 'PRODUCTION')
    test_count = sum(1 for x in issues if x['scope'] == 'TEST')
    print(f'DIAGNOSTIC_V1_1_COMPLETE files={len(files)} production_findings={prod_count} test_findings={test_count} output={out}')

if __name__ == '__main__':
    main()
