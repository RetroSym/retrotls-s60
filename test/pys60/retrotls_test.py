# RetroTLS test 0.1.0: checks retrotls.pyd (HTTPS / TLS 1.2 downloads) on an
# S60 3rd Edition phone with Python for S60 1.4.5 (Python 2.2), or with
# Python for S60 2.0 (Nokia 808; kf_retrotls.pyd, see build.sh sis20).
# Downloads catalog.txt and RetroCamKey.sis to E:\ (C:\Data\ without a card),
# checks the sizes, then checks that two bad certificates are refused.
# Everything goes to E:\retrotls_log.txt as well as the screen.
# Python 2.2: no sets, no sorted(), no enumerate(), ASCII only.
import sys
import os
import e32
import appuifw

VERSION = u"0.2.0"

if os.path.exists("E:\\"):
    ROOT = "E:\\"
else:
    ROOT = "C:\\Data\\"
LOG = ROOT + "retrotls_log.txt"

# (label, url, file name, expected size: >0 exact, 0 any non-empty, -1 must fail)
TESTS = [
    ("catalog.txt", "https://manojanasuri16.github.io/RetroArchive/catalog.txt",
     "retrotls_catalog.txt", 0),
    ("RetroCamKey.sis (302 redirect)",
     "https://github.com/manojanasuri16/RetroCamKey/releases/download/v0.1.0/RetroCamKey.sis",
     "retrotls_RetroCamKey.sis", 13452),
    ("expired cert (must fail)", "https://expired.badssl.com/", "retrotls_bad1.bin", -1),
    ("wrong host (must fail)", "https://wrong.host.badssl.com/", "retrotls_bad2.bin", -1),
]

STATE_NAMES = {0: "queued", 1: "connecting", 2: "TLS handshake", 3: "waiting",
               4: "downloading", 5: "done", 6: "failed", 7: "cancelled"}

text = appuifw.Text()
appuifw.app.title = u"RetroTLS test"
appuifw.app.body = text
_cancel = [0]
_lock = e32.Ao_lock()


def plain_log(msg):
    try:
        f = open(LOG, "a")
        f.write(msg + "\r\n")
        f.close()
    except:
        pass


def say(msg):
    try:
        text.add(unicode(msg, "latin-1") + u"\n")
    except:
        pass


rt = None
try:
    import retrotls
    rt = retrotls
except:
    err1 = str(sys.exc_info()[1])
    try:
        import imp
        rt = imp.load_dynamic("retrotls", "retrotls.pyd")
    except:
        plain_log("RetroTLS test: cannot load retrotls.pyd: " + err1 + " / " +
                  str(sys.exc_info()[1]))
        say("Cannot load retrotls.pyd: " + err1)


def log(msg):
    if rt is not None:
        rt.log_line(msg)
    else:
        plain_log(msg)
    say(msg)


def run_one(label, url, name, expect, iap):
    path = ROOT + name
    try:
        os.remove(path)
    except:
        pass
    log("== " + label)
    if iap:
        h = rt.start(url, path, iap)
    else:
        h = rt.start(url, path)
    last = None
    while 1:
        st = rt.status(h)
        state = st[0]
        if state >= rt.DONE:
            break
        shown = (state, st[1] / 16384)
        if shown != last:
            last = shown
            s = STATE_NAMES.get(state, str(state))
            if state == rt.BODY:
                s = s + " %d / %d" % (st[1], st[2])
            appuifw.app.title = unicode(s[:30], "latin-1")
        if _cancel[0]:
            rt.cancel(h)
        e32.ao_sleep(0.2)
    info = rt.info(h)
    rt.close(h)
    err, detail, http, redirects, msg, host = info
    log("   " + msg + " (err %d, detail %d, http %d, redirects %d)" % (err, detail, http, redirects))
    ok = 0
    if expect < 0:
        ok = (err == rt.E_TLS)
        if ok:
            log("   PASS: refused as it should be")
        else:
            log("   FAIL: expected a TLS certificate error")
    elif err == 0:
        size = -1
        try:
            size = os.path.getsize(path)
        except:
            pass
        if expect > 0:
            ok = (size == expect)
        else:
            ok = (size > 0)
        if ok:
            log("   PASS: %d bytes saved to %s" % (size, path))
        else:
            log("   FAIL: file size %d, expected %d" % (size, expect))
        if ok and name.find("catalog") >= 0:
            try:
                f = open(path, "r")
                first = f.readline()
                f.close()
                log("   first line: " + first.strip()[:40])
            except:
                pass
    else:
        log("   FAIL")
    return ok


def run_all(iap):
    if rt is None:
        return
    rt.set_log(LOG)
    log("RetroTLS test " + str(VERSION) + ", " + rt.version())
    log("Python " + sys.version.split(" ")[0] + ", platform " + sys.platform)
    try:
        import time
        log("phone time " + time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time())))
    except:
        pass
    passed = 0
    for t in TESTS:
        if _cancel[0]:
            break
        try:
            if run_one(t[0], t[1], t[2], t[3], iap):
                passed = passed + 1
        except:
            log("   ERROR " + str(sys.exc_info()[0]) + ": " + str(sys.exc_info()[1]))
    log("%d of %d tests passed" % (passed, len(TESTS)))
    appuifw.app.title = unicode("RetroTLS: %d/%d passed" % (passed, len(TESTS)))
    rt.log_line("----")


def run_default():
    _cancel[0] = 0
    run_all(0)


def run_ap():
    apid = None
    try:
        import btsocket          # Python for S60 2.0
        apid = btsocket.select_access_point()
    except ImportError:
        try:
            import socket
            apid = socket.select_access_point()
        except:
            apid = None
    except:
        apid = None
    if apid is None:
        return
    _cancel[0] = 0
    run_all(int(apid))


def stop():
    _cancel[0] = 1


def quit():
    _cancel[0] = 1
    try:
        if rt is not None:
            rt.shutdown()
    except:
        pass
    _lock.signal()


appuifw.app.menu = [(u"Run tests", run_default), (u"Run with access point...", run_ap),
                    (u"Stop", stop), (u"Exit", quit)]
appuifw.app.exit_key_handler = quit
say("RetroTLS test " + str(VERSION))
say("Options > Run tests (uses the default connection) or Run with access point.")
say("Files and log go to " + ROOT)
_lock.wait()
