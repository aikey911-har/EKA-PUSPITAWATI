#!/usr/bin/env python3
"""Read-only source diagnostic for EKA-PUSPITAWATI CMYK V5.2 LITE."""
from __future__ import annotations
import argparse, csv, json, os, re, hashlib
from pathlib import Path
from datetime import datetime, timezone

SKIP_DIRS = {'.git','.gradle','build','.idea','.kotlin','node_modules'}
TEXT_EXTS = {'.kt','.kts','.java','.xml','.gradle','.properties','.pro','.md','.yml','.yaml','.json','.cpp','.h','.c','.txt'}
issues=[]
checks=[]

def add_check(name, status, detail): checks.append({'check':name,'status':status,'detail':detail})
def add_issue(severity, category, file, line, code, detail, recommendation):
    key=f'{category}|{file}|{line}|{code}'
    ident='APK-'+hashlib.sha256(key.encode()).hexdigest()[:10].upper()
    issues.append({'id':ident,'severity':severity,'category':category,'file':file,'line':line,'code':code,'detail':detail,'recommendation':recommendation,'status':'NEEDS_REVIEW'})

def iter_files(root):
    for p in root.rglob('*'):
        if not p.is_file() or any(part in SKIP_DIRS for part in p.parts): continue
        if p.suffix.lower() in TEXT_EXTS: yield p

def scan(root):
    files=list(iter_files(root)); add_check('SOURCE_FILES', 'PASS' if files else 'FAIL', f'{len(files)} berkas teks sumber diperiksa')
    patterns=[
      ('MEDIUM','CRASH_RISK',re.compile(r'!!'), 'Operator non-null (!!) dapat memicu NullPointerException.', 'Periksa alur null dan gunakan validasi/null-safe bila sesuai.'),
      ('MEDIUM','ASYNC_RISK',re.compile(r'GlobalScope\.(launch|async)'), 'GlobalScope dapat membuat pekerjaan melewati lifecycle pemilik.', 'Gunakan lifecycleScope/viewModelScope atau scope terkelola.'),
      ('MEDIUM','THREAD_RISK',re.compile(r'Thread\s*\('), 'Pembuatan Thread manual perlu audit lifecycle dan penutupan.', 'Pastikan thread dihentikan dan pertimbangkan coroutine/Executor terkelola.'),
      ('MEDIUM','RESOURCE_RISK',re.compile(r'BitmapFactory\.decode(File|Stream|ByteArray)'), 'Decode bitmap dapat memakai memori besar.', 'Gunakan sampling/batas dimensi dan kelola recycle/ownership bitmap.'),
      ('HIGH','SECURITY_RISK',re.compile(r'(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*[\"\'][^\"\']{8,}[\"\']'), 'Kemungkinan kredensial tertulis langsung di source.', 'Pindahkan rahasia ke GitHub Secrets/backend; rotasi bila benar-benar rahasia.'),
      ('LOW','MAINTENANCE',re.compile(r'\b(TODO|FIXME|XXX)\b'), 'Penanda pekerjaan belum selesai ditemukan.', 'Tinjau apakah pekerjaan masih relevan sebelum release.'),
    ]
    for p in files:
      rel=p.relative_to(root).as_posix()
      try: lines=p.read_text(encoding='utf-8',errors='replace').splitlines()
      except Exception as e:
        add_issue('LOW','READ_ERROR',rel,0,'FILE_READ',str(e),'Periksa encoding dan akses berkas.'); continue
      for n,line in enumerate(lines,1):
        for sev,cat,rx,detail,rec in patterns:
          if rx.search(line): add_issue(sev,cat,rel,n,line.strip()[:180],detail,rec)
    # Structural/config checks
    required=['settings.gradle.kts','app/build.gradle.kts','app/src/main/AndroidManifest.xml']
    for rel in required:
      ok=(root/rel).is_file(); add_check('REQUIRED:'+rel,'PASS' if ok else 'FAIL','Ditemukan' if ok else 'Tidak ditemukan')
      if not ok: add_issue('CRITICAL','PROJECT_STRUCTURE',rel,0,'MISSING_REQUIRED_FILE','Berkas inti proyek tidak ditemukan.','Pastikan arsip source lengkap dan root proyek benar.')
    gradle=root/'app/build.gradle.kts'
    if gradle.exists():
      txt=gradle.read_text(encoding='utf-8',errors='replace')
      for label,rx,expected in [
        ('NAMESPACE',r'namespace\s*=\s*[\"\']id\.desa\.ekapuspitawati[\"\']','id.desa.ekapuspitawati'),
        ('APPLICATION_ID',r'applicationId\s*=\s*[\"\']id\.desa\.ekapuspitawati[\"\']','id.desa.ekapuspitawati'),
        ('ROOM_VERSION_27',r'(?i)(version\s*=\s*27|version\s*:\s*Int\s*=\s*27)','Room DB version 27')]:
        # Room version may be declared in a different file; report as review if not in app gradle.
        found=bool(re.search(rx,txt))
        if label=='ROOM_VERSION_27':
          found=found or any(re.search(rx,p.read_text(encoding='utf-8',errors='replace')) for p in files if p.suffix.lower() in {'.kt','.kts'})
        add_check(label,'PASS' if found else 'REVIEW', f'{expected}: '+('terdeteksi' if found else 'tidak terverifikasi otomatis'))
        if label!='ROOM_VERSION_27' and not found: add_issue('CRITICAL','IDENTITY', 'app/build.gradle.kts',0,label,'Identitas aplikasi tidak cocok dengan nilai yang dipertahankan.','Jangan ubah applicationId/namespace; periksa konfigurasi proyek.')
    # Manifest permissions and camera feature checks
    manifest=root/'app/src/main/AndroidManifest.xml'
    if manifest.exists():
      m=manifest.read_text(encoding='utf-8',errors='replace')
      if 'android.permission.CAMERA' not in m: add_issue('HIGH','CAMERA_CONFIG',manifest.relative_to(root).as_posix(),0,'CAMERA_PERMISSION_MISSING','Permission kamera tidak terlihat pada manifest.','Periksa kebutuhan permission kamera dan runtime request.')
      else: add_check('CAMERA_PERMISSION','PASS','Permission CAMERA ditemukan di manifest')
    # Hash inventory of source files
    return files

def write_reports(outdir, root, files):
    outdir.mkdir(parents=True,exist_ok=True)
    now=datetime.now(timezone.utc).isoformat()
    summary={'engine':'GLOBAL APK DIAGNOSTIC & ERROR MAPPING ENGINE','version':'1.0','project':'EKA-PUSPITAWATI CMYK V5.2 LITE','generated_utc':now,'source_root':str(root),'files_scanned':len(files),'checks':checks,'issue_count':len(issues),'severity_counts':{s:sum(1 for x in issues if x['severity']==s) for s in ['CRITICAL','HIGH','MEDIUM','LOW']},'issues':issues,'limitations':['Static scan tidak membuktikan semua temuan sebagai bug.','Tidak menemukan bug yang hanya muncul pada perangkat tanpa runtime test.','Pemeriksaan Room version dan identitas bergantung pada deklarasi yang dikenali.']}
    (outdir/'diagnostic-report.json').write_text(json.dumps(summary,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    fields=['id','severity','category','file','line','code','detail','recommendation','status']
    with (outdir/'diagnostic-findings.csv').open('w',newline='',encoding='utf-8-sig') as f:
      w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(issues)
    md=['# GLOBAL APK DIAGNOSTIC REPORT v1.0','',f'- Proyek: EKA-PUSPITAWATI CMYK V5.2 LITE',f'- Waktu UTC: {now}',f'- Berkas diperiksa: {len(files)}',f'- Temuan: {len(issues)}','', '## Ringkasan tingkat risiko','']
    for sev,count in summary['severity_counts'].items(): md.append(f'- {sev}: {count}')
    md += ['', '## Pemeriksaan struktur/config','', '| Pemeriksaan | Status | Detail |','|---|---|---|']
    md += [f"| {c['check']} | {c['status']} | {c['detail'].replace('|','/')} |" for c in checks]
    md += ['', '## Daftar temuan','']
    if issues:
      md += ['| ID | Risiko | Kategori | File:baris | Temuan |','|---|---|---|---|---|']
      md += [f"| {x['id']} | {x['severity']} | {x['category']} | {x['file']}:{x['line']} | {x['detail']} |" for x in issues]
      md += ['', '### Rekomendasi', '']
      md += [f"- **{x['id']}** — {x['recommendation']}" for x in issues]
    else: md.append('Tidak ada pola temuan dari pemeriksaan statis awal. Ini bukan jaminan bebas bug.')
    md += ['', '## Batasan audit','']+[f'- {x}' for x in summary['limitations']]
    (outdir/'diagnostic-report.md').write_text('\n'.join(md)+'\n',encoding='utf-8')
    with (outdir/'source-inventory.sha256').open('w',encoding='utf-8') as f:
      for p in files: f.write(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(root).as_posix()}\n")

def main():
  ap=argparse.ArgumentParser(); ap.add_argument('--project',required=True); ap.add_argument('--out',default='diagnostic-output'); a=ap.parse_args()
  root=Path(a.project).resolve(); out=Path(a.out).resolve()
  if not root.is_dir(): raise SystemExit(f'Project directory tidak ditemukan: {root}')
  files=scan(root); write_reports(out,root,files)
  print(f'DIAGNOSTIC_COMPLETE files={len(files)} findings={len(issues)} output={out}')
if __name__=='__main__': main()
