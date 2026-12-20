"""Проверка, что подпись реально закрывает дыру, а не украшает лог.

Кейсы:
  1. подписанный blox-inject.exe сам себя признаёт (list --json -> ok);
  2. испорченный .text инжектора -> отказ stage=selfsig, код возврата != 0;
  3. payload без .sig -> отказ stage=verify "missing";
  4. битый байт в .sig -> отказ "invalid";
  5. правка .text payload'а при старой подписи -> отказ "invalid";
  6. та же правка + переподпись ключом release -> attach идёт дальше
     (доказывает, что проверяется именно .text, а не имя файла).

Все target-процессы здесь только свои (notepad.exe), Roblox не трогается.
"""
import json
import os
import shutil
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BIN = os.path.join(ROOT, "build", "bin")
INJ = os.path.join(BIN, "blox-inject.exe")
DLL = os.path.join(BIN, "bloxagent.dll")
SIG = DLL + ".sig"
WORK = os.path.join(ROOT, "build", "sigguard")
KEY = os.environ.get("BLOXAGENT_RELEASE_KEY", "")
SIGNER = os.path.join(ROOT, "injector", "sign_payload.ps1")

fails = []


def fail(msg):
    print("FAIL:", msg)
    fails.append(msg)


def text_range(path):
    """(raw offset, raw size) of .text in a PE file."""
    with open(path, "rb") as f:
        b = f.read()
    e = struct.unpack_from("<I", b, 0x3C)[0]
    nsec = struct.unpack_from("<H", b, e + 6)[0]
    opt = struct.unpack_from("<H", b, e + 20)[0]
    sec = e + 24 + opt
    for i in range(nsec):
        o = sec + i * 40
        if b[o:o + 8].rstrip(b"\0") == b".text":
            raw = struct.unpack_from("<I", b, o + 20)[0]
            size = struct.unpack_from("<I", b, o + 16)[0]
            return raw, size
    raise RuntimeError("no .text in " + path)


def flip_text_byte(path):
    raw, _size = text_range(path)
    with open(path, "r+b") as f:
        f.seek(raw + 0x40)
        b = f.read(1)
        f.seek(raw + 0x40)
        f.write(bytes([b[0] ^ 0x5A]))
    return raw + 0x40


def run(exe, args):
    p = subprocess.run([exe] + args, capture_output=True, text=True, timeout=60)
    out = None
    for line in reversed((p.stdout or "").strip().splitlines()):
        try:
            out = json.loads(line)
            break
        except Exception:
            continue
    return p.returncode, out, (p.stderr or "").strip()


def expect_refusal(label, exe, args, stage, needle):
    rc, out, err = run(exe, args)
    ok = (rc != 0 and isinstance(out, dict) and out.get("ok") is False
          and out.get("stage") == stage and needle in (out.get("error") or ""))
    print("%-22s rc=%d stage=%s error=%r" % (label, rc, (out or {}).get("stage"), (out or {}).get("error")))
    if not ok:
        fail("%s: ожидался отказ stage=%s (%s), stderr=%r" % (label, stage, needle, err[-400:]))
    return out


def start_notepad():
    proc = subprocess.Popen(["notepad.exe"])
    time.sleep(1.5)
    return proc


def main():
    for p in (INJ, DLL, SIG):
        if not os.path.exists(p):
            print("SKIP: нет", p)
            return 2
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)

    # 1. подписанный инжектор сам себя признаёт
    rc, out, err = run(INJ, ["list", "--json"])
    print("%-22s rc=%d ok=%s" % ("selfsigned list", rc, (out or {}).get("ok")))
    if rc != 0 or not (out or {}).get("ok"):
        fail("подписанный бинарь не прошёл само-проверку: %r" % err[-400:])

    # 2. правка .text инжектора
    tampered_exe = os.path.join(WORK, "blox-inject-tampered.exe")
    shutil.copyfile(INJ, tampered_exe)
    flip_text_byte(tampered_exe)
    expect_refusal("exe .text patched", tampered_exe, ["list", "--json"], "selfsig", "signature")

    proc = start_notepad()
    try:
        pid = str(proc.pid)

        # 3. payload без .sig
        unsigned = os.path.join(WORK, "unsigned.dll")
        shutil.copyfile(DLL, unsigned)
        expect_refusal("payload unsigned", INJ, ["attach", "--pid", pid, "--dll", unsigned, "--method", "manual"], "verify", "missing")

        # 4. битый .sig
        badsig = os.path.join(WORK, "badsig.dll")
        shutil.copyfile(DLL, badsig)
        shutil.copyfile(SIG, badsig + ".sig")
        with open(badsig + ".sig", "r+b") as f:
            f.seek(63)
            f.write(b"\x00")
        expect_refusal("payload bad signature", INJ, ["attach", "--pid", pid, "--dll", badsig, "--method", "manual"], "verify", "invalid")

        # 5. правка .text при старой подписи
        tamper = os.path.join(WORK, "tampered.dll")
        shutil.copyfile(DLL, tamper)
        shutil.copyfile(SIG, tamper + ".sig")
        flip_text_byte(tamper)
        expect_refusal("payload .text patched", INJ, ["attach", "--pid", pid, "--dll", tamper, "--method", "manual"], "verify", "invalid")

        # 6. та же правка + переподпись release-ключом -> проверка пройдена
        if not KEY or not os.path.exists(KEY):
            print("%-22s SKIP: задай BLOXAGENT_RELEASE_KEY=<путь к release-ключу>" % "payload resigned")
        else:
            resigned = os.path.join(WORK, "resigned.dll")
            shutil.copyfile(tamper, resigned)
            shutil.copyfile(tamper + ".sig", resigned + ".sig")
            sign = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", SIGNER,
                                   "-Dll", resigned, "-Key", KEY], capture_output=True, text=True, timeout=120)
            print("%-22s signer rc=%d %s" % ("payload resigned", sign.returncode, (sign.stdout or "").strip()[:160]))
            if sign.returncode != 0:
                fail("переподпись не удалась: %r" % (sign.stderr or sign.stdout)[-400:])
            rc, out, err = run(INJ, ["attach", "--pid", pid, "--dll", resigned, "--method", "manual"])
            print("%-22s rc=%d ok=%s base=%s note=%r" % ("resigned attach", rc, (out or {}).get("ok"), (out or {}).get("base"), (out or {}).get("note")))
            if rc != 0 or not (out or {}).get("ok"):
                fail("переподписанный payload не прошёл: %r" % err[-400:])
            if proc.poll() is not None:
                fail("notepad умер после manual map")
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)

    print()
    if fails:
        print("GUARD FAIL (%d)" % len(fails))
        return 1
    print("GUARD PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
