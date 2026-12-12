// retrotls.pyd: HTTPS (TLS 1.2) downloads for Python for S60 1.4.5 on
// S60 3rd Edition (FP1 N82, FP2 N79), built on the RetroTLS core (BearSSL).
// The same source builds kf_retrotls.pyd for Python for S60 2.0
// (retrotls_py25.mmp, Nokia 808).
//
// Python API (all calls return at once; the work runs in one native worker
// thread that never touches Python):
//   h = retrotls.start(url, path[, iap])   queue a download of url to path
//   h = retrotls.request(url, path, headers, body[, iap[, flags]])   (0.2.0)
//   obj = retrotls.jloads(utf8_bytes)   native JSON reader               (0.3.0)
//       headers: extra lines "Name: value" joined by "\r\n" ("" = none);
//       body: POST body ("" = GET); flags: APPEND = add to the end of an
//       existing file (on failure it is cut back to its old size)
//   retrotls.status(h) -> (state, bytes, total, err)
//   retrotls.info(h)   -> (err, detail, http_status, redirects, message, host)
//   retrotls.cancel(h); retrotls.close(h)  (close frees a finished handle)
//   retrotls.set_log(path)   also append the native log to this file ("" = off)
//   retrotls.log_line(text)  write a line to that log; retrotls.log() -> recent lines
//   retrotls.version(); retrotls.shutdown()  (ends the thread and the connection)
// iap = an IAP id (from socket.select_access_point()) to use without a prompt;
// without it RConnection::Start() uses the phone's default connection, so the
// usual "Select access point" prompt appears when that is set to Always ask.
// The connection stays up between downloads until shutdown().
// 0.4.0: the worker also keeps ONE idle TLS connection (HTTP keep-alive) to the
// last host and reuses it for the next job to that host (not after 25 s idle, a
// Connection: close answer, an error, another host/IAP, cancel or shutdown());
// TLS sessions are remembered per host to resume cheaply. The log says
// "reused connection" or "new connection" for every request.
//
// MIT licence, see ../../LICENSE.

#include <e32base.h>
#include <e32std.h>
#include <e32math.h>
#include <es_sock.h>
#include <in_sock.h>
#include <commdbconnpref.h>
#include <f32file.h>
#include <hal.h>
#include <random.h>

#include "Python.h"
#include "symbian_python_ext_util.h"

#include "rtls.h"

// ------------------------------------------------------------------ states

enum {
    ST_QUEUED = 0, ST_CONNECTING = 1, ST_TLS = 2, ST_WAITING = 3, ST_BODY = 4,
    ST_DONE = 5, ST_FAILED = 6, ST_CANCELLED = 7
};

const TInt KMaxJobs = 8;
const TInt KPollUs = 250000;          // cancel/timeout check interval
const TInt KDnsSecs = 40;
const TInt KConnectSecs = 40;
const TInt KIoSecs = 60;
const TInt KStartSecs = 180;          // RConnection::Start (user may be choosing an AP)
const TInt KWorkerStack = 0x10000;    // 64 KB: BearSSL RSA-4096/ECDSA checks need several KB
const TInt KWorkerHeapMin = 0x10000;
const TInt KWorkerHeapMax = 0x200000;
const TInt KFileBuf = 16384;
const TInt F_APPEND = 1;
const TInt KMaxBody = 0x40000;        // 256 KB request body
const TInt KMaxHeaders = 32768;   // a signed request carries a ~3 KB cookie plus a field mask

struct TJob {
    volatile TInt iState;
    volatile TInt iCancel;
    volatile TInt iDone;
    volatile TInt iTotal;
    TInt iHandle;
    TInt iErr, iDetail, iHttp, iRedirects;
    TInt iIap;
    TInt iFlags;             // F_APPEND
    char* iHeaders;          // NULL or extra header lines (Python thread's heap)
    TUint8* iBody;           // NULL or the POST body
    TInt iBodyLen;
    char iUrl[RTLS_URL_MAX];
    char iPath[KMaxFileName + 1];
    char iMsg[200];
    char iHost[RTLS_HOST_MAX];
};

// ------------------------------------------------------------------ globals
// (EPOCALLOWDLLDATA; one copy per process)

static TJob* g_jobs[KMaxJobs];
static TInt g_nextHandle = 1;
static RSemaphore g_sem;            // one signal per queued job (or shutdown)
static RCriticalSection g_lock;     // log buffer + job table
static TBool g_inited = EFalse;
static RThread g_thread;
static TBool g_threadUp = EFalse;
static volatile TInt g_quit = 0;
static TInt g_threadSeq = 0;

static char g_log[4096];
static TInt g_loglen = 0;
static TFileName g_logPath;        // empty = no file

// ------------------------------------------------------------------ log

static void AppendFile(RFs& aFs, const TDesC8& aLine)
{
    if (g_logPath.Length() == 0)
        return;
    RFile f;
    TInt err = f.Open(aFs, g_logPath, EFileWrite | EFileShareAny);
    if (err == KErrNotFound)
        err = f.Create(aFs, g_logPath, EFileWrite | EFileShareAny);
    if (err != KErrNone)
        return;
    TInt pos = 0;
    f.Seek(ESeekEnd, pos);
    f.Write(aLine);
    f.Close();
}

// aFs may be NULL (then a session is opened for the file write)
static void Log(RFs* aFs, const char* aText)
{
    TBuf8<512> line;
    TTime now;
    now.HomeTime();
    TDateTime dt = now.DateTime();
    line.AppendFormat(_L8("%02d:%02d:%02d "), dt.Hour(), dt.Minute(), dt.Second());
    TPtrC8 t((const TUint8*)aText);
    line.Append(t.Left(line.MaxLength() - line.Length() - 2));
    line.Append(_L8("\r\n"));
    g_lock.Wait();
    TInt n = line.Length();
    if (g_loglen + n > (TInt)sizeof(g_log)) {
        TInt keep = (TInt)sizeof(g_log) / 2;
        if (keep > g_loglen) keep = g_loglen;
        Mem::Copy(g_log, g_log + g_loglen - keep, keep);
        g_loglen = keep;
    }
    if (n <= (TInt)sizeof(g_log) - g_loglen) {
        Mem::Copy(g_log + g_loglen, line.Ptr(), n);
        g_loglen += n;
    }
    if (aFs) {
        AppendFile(*aFs, line);
    } else if (g_logPath.Length()) {
        RFs fs;
        if (fs.Connect() == KErrNone) {
            AppendFile(fs, line);
            fs.Close();
        }
    }
    g_lock.Signal();
}

static void LogNum(RFs* aFs, const char* aText, TInt a, TInt b = 0)
{
    TBuf8<300> s;
    s.Copy(TPtrC8((const TUint8*)aText).Left(240));
    s.Append(' ');
    s.AppendNum(a);
    s.Append(' ');
    s.AppendNum(b);
    s.Append(TChar(0));
    Log(aFs, (const char*)s.Ptr());
}

static void CopyZ(char* aDst, TInt aCap, const char* aSrc)
{
    TInt i = 0;
    while (aSrc[i] && i + 1 < aCap) { aDst[i] = aSrc[i]; i++; }
    aDst[i] = 0;
}

// ------------------------------------------------------------------ worker

enum { W_RESOLVER, W_SOCKET, W_CONN };

class CWorker
{
public:
    RFs iFs;
    RSocketServ iSs;
    RConnection iConn;
    TBool iConnOpen;
    TBool iConnUp;
    TInt iConnIap;
    TBool iFreshConn;       // the connection was started for this job
    RHostResolver iRes;
    RSocket iSock;
    TBool iSockOpen;
    RTimer iTimer;
    TJob* iJob;
    rtls_ctx* iCtx;
    RFile iFile;
    TBool iFileOpen;
    TUint8* iFbuf;
    TInt iFlen;
    TInt iFileErr;
    TUint32 iTimings[16];
    TInt iTimingN;
    TInt iLastProgress;
    TInt iAppendBase;       // size of the file before an APPEND job
    rtls_io iIo;            // callbacks (also used by rtls_drop)

    TInt Wait(TRequestStatus& aStat, TInt aSecs, TInt aWhich);
    void CancelOp(TInt aWhich);
    TInt StartNet();
    void StopNet();
    void AddTiming() { iTimings[iTimingN++ & 15] = User::FastCounter(); }
    void Entropy(unsigned char* aBuf, size_t aLen);
    void RunJob(TJob* aJob);
    void SetupIo();
    void DropConn();
    TInt Flush();
};

// Waits for aStat, checking every KPollUs for cancel and for the timeout
// (aSecs, 0 = none). On cancel/timeout the operation is cancelled and the
// request is collected, so no stray signal is left.
TInt CWorker::Wait(TRequestStatus& aStat, TInt aSecs, TInt aWhich)
{
    TInt ticks = 0;
    for (;;) {
        TRequestStatus ts;
        iTimer.After(ts, KPollUs);
        User::WaitForRequest(aStat, ts);
        if (aStat != KRequestPending) {
            iTimer.Cancel();
            User::WaitForRequest(ts);
            AddTiming();
            return aStat.Int();
        }
        ticks++;
        TBool cancel = iJob && iJob->iCancel;
        TBool timeout = aSecs > 0 && ticks >= aSecs * (1000000 / KPollUs);
        if (cancel || timeout || g_quit) {
            CancelOp(aWhich);
            User::WaitForRequest(aStat);
            return (cancel || g_quit) ? KErrCancel : KErrTimedOut;
        }
    }
}

void CWorker::CancelOp(TInt aWhich)
{
    switch (aWhich) {
    case W_RESOLVER: iRes.Cancel(); break;
    case W_SOCKET: iSock.CancelAll(); break;
    case W_CONN:
        // RConnection has no CancelStart; closing the subsession completes it
        iConn.Close();
        iConnOpen = EFalse;
        iConnUp = EFalse;
        break;
    }
}

void CWorker::StopNet()
{
    if (iSockOpen) { iSock.Close(); iSockOpen = EFalse; }
    if (iConnOpen) { iConn.Close(); iConnOpen = EFalse; }
    iConnUp = EFalse;
}

TInt CWorker::StartNet()
{
    iFreshConn = EFalse;
    if (iConnUp && iConnIap == iJob->iIap)
        return KErrNone;
    StopNet();
    TInt err = iConn.Open(iSs);
    if (err != KErrNone) {
        LogNum(&iFs, "RConnection::Open failed", err);
        return err;
    }
    iConnOpen = ETrue;
    TRequestStatus st;
    TCommDbConnPref pref;
    if (iJob->iIap > 0) {
        LogNum(&iFs, "starting connection, IAP", iJob->iIap);
        pref.SetIapId(iJob->iIap);
        pref.SetDialogPreference(ECommDbDialogPrefDoNotPrompt);
        iConn.Start(pref, st);
    } else {
        Log(&iFs, "starting the default connection (the phone may ask for an access point)");
        iConn.Start(st);
    }
    err = Wait(st, KStartSecs, W_CONN);
    if (err != KErrNone) {
        LogNum(&iFs, "connection start failed", err);
        StopNet();
        return err;
    }
    iConnUp = ETrue;
    iConnIap = iJob->iIap;
    iFreshConn = ETrue;
    Log(&iFs, "connection up");
    return KErrNone;
}

void CWorker::Entropy(unsigned char* aBuf, size_t aLen)
{
    // Everything here is hashed into the core's SHA-256 pool.
    struct {
        TUint32 r[8];
        TUint32 fast, tick, ntick;
        TInt64 home, utc;
        TInt hal[6];
        TUint32 tid, pid, sp, heap, heapsz;
        TUint32 jitter[16];
        TUint32 timings[16];
    } e;
    Mem::FillZ(&e, sizeof e);
    for (TInt i = 0; i < 8; i++) e.r[i] = Math::Random();
    e.fast = User::FastCounter();
    e.tick = User::TickCount();
    e.ntick = User::NTickCount();
    TTime t;
    t.HomeTime(); e.home = t.Int64();
    t.UniversalTime(); e.utc = t.Int64();
    HAL::Get(HALData::EMemoryRAMFree, e.hal[0]);
    HAL::Get(HALData::EMachineUid, e.hal[1]);
    HAL::Get(HALData::ESystemTickPeriod, e.hal[2]);
    HAL::Get(HALData::ECPUSpeed, e.hal[3]);
    HAL::Get(HALData::EPowerBatteryStatus, e.hal[4]);
    HAL::Get(HALData::EDisplayState, e.hal[5]);
    e.tid = (TUint32)RThread().Id();
    e.pid = (TUint32)RProcess().Id();
    e.sp = (TUint32)&e;
    e.heap = (TUint32)iCtx;
    TInt biggest = 0;
    e.heapsz = (TUint32)User::Available(biggest) ^ ((TUint32)biggest << 7);
    // timing jitter: short sleeps measured with the fast counter
    for (TInt j = 0; j < 16; j++) {
        TUint32 a = User::FastCounter();
        if (j & 3) User::AfterHighRes(1); else User::After(0);
        e.jitter[j] = User::FastCounter() - a;
    }
    // socket/connection timings gathered so far (DNS, connect, start)
    Mem::Copy(e.timings, iTimings, sizeof iTimings);
    rtls_entropy_add(iCtx, &e, sizeof e);

    // the system CSPRNG (random server), if it answers
    TPtr8 out(aBuf, 0, (TInt)aLen);
    out.SetLength((TInt)aLen);
    out.FillZ();
    RRandomSession rs;
    TRAPD(err, rs.ConnectL());
    if (err == KErrNone) {
        err = rs.GetRandom(out);
        rs.Close();
    }
    if (err != KErrNone) {
        LogNum(&iFs, "random server unavailable, using local sources only", err);
        out.SetLength((TInt)aLen);
        for (TInt k = 0; k < (TInt)aLen; k++)
            aBuf[k] = (unsigned char)(Math::Random() ^ User::FastCounter());
    }
}

// ---------------------------------------------------------- core callbacks

static CWorker* W(void* aCtx) { return (CWorker*)aCtx; }

static int cb_connect(void* ctx, const char* host, int port, int* oserr)
{
    CWorker* w = W(ctx);
    const TInt KMaxAddrs = 8;
    const TInt KPerAddrSecs = 8;   // short per-address timeout; next address on failure
    for (TInt attempt = 0; attempt < 2; attempt++) {
        TInt err = w->StartNet();
        if (err == KErrCancel) return RTLS_E_CANCEL;
        if (err != KErrNone) { *oserr = err; return RTLS_E_NET; }

        TInetAddr addrs[KMaxAddrs];
        TInt n = 0;
        TBuf<RTLS_HOST_MAX> h;
        h.Copy(TPtrC8((const TUint8*)host).Left(RTLS_HOST_MAX - 1));
        if (addrs[0].Input(h) == KErrNone) {
            n = 1;
        } else {
            err = w->iRes.Open(w->iSs, KAfInet, KProtocolInetUdp, w->iConn);
            if (err == KErrNone) {
                TNameEntry ne;
                TRequestStatus st;
                w->iRes.GetByName(h, ne, st);
                err = w->Wait(st, KDnsSecs, W_RESOLVER);
                while (err == KErrNone && n < KMaxAddrs) {
                    TInetAddr a(ne().iAddr);
                    if (a.Family() == KAfInet) addrs[n++] = a;
                    w->iRes.Next(ne, st);
                    if (w->Wait(st, 5, W_RESOLVER) != KErrNone) break;
                }
                if (n > 0) err = KErrNone;
                w->iRes.Close();
            }
            if (err == KErrCancel) return RTLS_E_CANCEL;
            if (err == KErrNone && n == 0) err = KErrNotFound;
            if (err != KErrNone) {
                LogNum(&w->iFs, "DNS lookup failed", err, attempt);
                // a connection reused from an earlier job may have gone down
                if (!w->iFreshConn && attempt == 0 && err != KErrTimedOut) { w->StopNet(); continue; }
                *oserr = err;
                return err == KErrTimedOut ? RTLS_E_TIMEOUT : RTLS_E_DNS;
            }
        }
        TInt lastErr = KErrNone;
        for (TInt i = 0; i < n; i++) {
            TInetAddr addr = addrs[i];
            addr.SetPort(port);
            {
                TBuf<40> a;
                addr.Output(a);
                TBuf8<80> s;
                s.Copy(a);
                s.Insert(0, _L8("connecting to "));
                s.Append(TChar(0));
                Log(&w->iFs, (const char*)s.Ptr());
            }
            err = w->iSock.Open(w->iSs, KAfInet, KSockStream, KProtocolInetTcp, w->iConn);
            if (err != KErrNone) { lastErr = err; break; }
            w->iSockOpen = ETrue;
            TRequestStatus st;
            w->iSock.Connect(addr, st);
            err = w->Wait(st, n > 1 ? KPerAddrSecs : KConnectSecs, W_SOCKET);
            if (err == KErrNone) return 0;
            w->iSock.Close();
            w->iSockOpen = EFalse;
            if (err == KErrCancel) return RTLS_E_CANCEL;
            LogNum(&w->iFs, "TCP connect failed, trying next address", err, i);
            lastErr = err;
        }
        if (!w->iFreshConn && attempt == 0 && lastErr != KErrTimedOut) { w->StopNet(); continue; }
        *oserr = lastErr;
        return lastErr == KErrTimedOut ? RTLS_E_TIMEOUT : RTLS_E_CONNECT;
    }
    return RTLS_E_CONNECT;
}

static int cb_send(void* ctx, const unsigned char* buf, size_t len, int* oserr)
{
    CWorker* w = W(ctx);
    TPtrC8 p(buf, (TInt)len);
    TRequestStatus st;
    w->iSock.Write(p, st);
    TInt err = w->Wait(st, KIoSecs, W_SOCKET);
    if (err == KErrNone) return (int)len;
    *oserr = err;
    if (err == KErrCancel) return RTLS_IO_CANCEL;
    if (err == KErrTimedOut) return RTLS_IO_TIMEOUT;
    return RTLS_IO_ERR;
}

static int cb_recv(void* ctx, unsigned char* buf, size_t len, int* oserr)
{
    CWorker* w = W(ctx);
    TPtr8 p(buf, 0, (TInt)len);
    TSockXfrLength xl;
    TRequestStatus st;
    w->iSock.RecvOneOrMore(p, 0, st, xl);
    TInt err = w->Wait(st, KIoSecs, W_SOCKET);
    if (err == KErrNone) return p.Length() > 0 ? p.Length() : RTLS_IO_EOF;
    if (err == KErrEof) return RTLS_IO_EOF;
    *oserr = err;
    if (err == KErrCancel) return RTLS_IO_CANCEL;
    if (err == KErrTimedOut) return RTLS_IO_TIMEOUT;
    return RTLS_IO_ERR;
}

static void cb_close(void* ctx)
{
    CWorker* w = W(ctx);
    if (w->iSockOpen) {
        w->iSock.Close();
        w->iSockOpen = EFalse;
    }
}

static void cb_entropy(void* ctx, unsigned char* buf, size_t len)
{
    W(ctx)->Entropy(buf, len);
}

TInt CWorker::Flush()
{
    if (iFlen > 0 && iFileOpen) {
        TInt err = iFile.Write(TPtrC8(iFbuf, iFlen));
        iFlen = 0;
        return err;
    }
    iFlen = 0;
    return KErrNone;
}

static int cb_sink(void* ctx, const unsigned char* data, size_t len)
{
    CWorker* w = W(ctx);
    if (!w->iFileOpen) {
        TFileName fn;
        fn.Copy(TPtrC8((const TUint8*)w->iJob->iPath));
        w->iFs.MkDirAll(fn);   // KErrAlreadyExists is fine
        TInt err = KErrNotFound;
        w->iAppendBase = 0;
        if (w->iJob->iFlags & F_APPEND) {
            err = w->iFile.Open(w->iFs, fn, EFileWrite | EFileShareExclusive);
            if (err == KErrNone) {
                TInt pos = 0;
                err = w->iFile.Seek(ESeekEnd, pos);
                w->iAppendBase = pos;
                if (err != KErrNone) w->iFile.Close();
            }
        }
        if (err == KErrNotFound)
            err = w->iFile.Replace(w->iFs, fn, EFileWrite | EFileShareExclusive);
        if (err != KErrNone) {
            LogNum(&w->iFs, "cannot create the output file", err);
            return err;
        }
        w->iFileOpen = ETrue;
        w->iFlen = 0;
    }
    while (len > 0) {
        TInt n = KFileBuf - w->iFlen;
        if (n > (TInt)len) n = (TInt)len;
        Mem::Copy(w->iFbuf + w->iFlen, data, n);
        w->iFlen += n;
        data += n;
        len -= n;
        if (w->iFlen == KFileBuf) {
            TInt err = w->Flush();
            if (err != KErrNone) return err;
        }
    }
    return 0;
}

static int cb_progress(void* ctx, int phase, long done, long total)
{
    CWorker* w = W(ctx);
    TJob* j = w->iJob;
    j->iState = phase;   // the RTLS_PH_* values equal ST_CONNECTING..ST_BODY
    j->iDone = (TInt)done;
    j->iTotal = (TInt)total;
    if (phase == RTLS_PH_BODY && (done - w->iLastProgress >= 65536 || done == 0)) {
        w->iLastProgress = (TInt)done;
        LogNum(&w->iFs, "progress", (TInt)done, (TInt)total);
    }
    return j->iCancel || g_quit;
}

static void cb_log(void* ctx, const char* line)
{
    Log(&W(ctx)->iFs, line);
}

void CWorker::SetupIo()
{
    Mem::FillZ(&iIo, sizeof iIo);
    iIo.ctx = this;
    iIo.connect = cb_connect;
    iIo.send = cb_send;
    iIo.recv = cb_recv;
    iIo.close = cb_close;
    iIo.entropy = cb_entropy;
    iIo.sink = cb_sink;
    iIo.progress = cb_progress;
    iIo.log = cb_log;
}

// closes the kept-alive TLS connection (the socket), if any
void CWorker::DropConn()
{
    if (iCtx && rtls_idle(iCtx)) {
        Log(&iFs, "closing the kept-alive connection");
        rtls_drop(iCtx, &iIo);
    }
}

void CWorker::RunJob(TJob* aJob)
{
    iJob = aJob;
    iFileOpen = EFalse;
    iFlen = 0;
    iLastProgress = 0;
    rtls_io& io = iIo;
    // a kept connection belongs to the network that opened it
    if (rtls_idle(iCtx) && (!iConnUp || iConnIap != aJob->iIap))
        DropConn();

    // certificate time: the phone's UTC clock (the core uses the build
    // date instead when the clock is earlier than that)
    TTime now;
    now.UniversalTime();
    TDateTime dt = now.DateTime();
    unsigned long days = rtls_days_from_civil(dt.Year(), (TInt)dt.Month() + 1, dt.Day() + 1);
    unsigned long secs = dt.Hour() * 3600 + dt.Minute() * 60 + dt.Second();
    {
        TBuf8<120> s;
        s.Format(_L8("job %d: phone UTC %04d-%02d-%02d %02d:%02d, IAP %d"), aJob->iHandle,
            dt.Year(), (TInt)dt.Month() + 1, dt.Day() + 1, dt.Hour(), dt.Minute(), aJob->iIap);
        s.Append(TChar(0));
        Log(&iFs, (const char*)s.Ptr());
    }

    rtls_result* res = (rtls_result*)User::Alloc(sizeof(rtls_result));
    TInt code;
    if (!res) {
        code = RTLS_E_NOMEM;
    } else {
        TTime t0, t1;
        t0.UniversalTime();
        rtls_req req;
        Mem::FillZ(&req, sizeof req);
        req.headers = aJob->iHeaders;
        req.body = aJob->iBody;
        req.body_len = (size_t)aJob->iBodyLen;
        req.method = aJob->iBody ? "POST" : "GET";
        code = rtls_request(iCtx, aJob->iUrl, &req, &io, days, secs, res);
        t1.UniversalTime();
        TInt ms = (TInt)(t1.MicroSecondsFrom(t0).Int64() / 1000);
        LogNum(&iFs, "job finished: code, ms", code, ms);
    }
    // finish the file
    TInt ferr = KErrNone;
    if (code == RTLS_OK) {
        if (!iFileOpen) {   // empty body: still create the file
            unsigned char z = 0;
            ferr = cb_sink(this, &z, 0);
        }
        if (ferr == KErrNone) ferr = Flush();
        if (ferr == KErrNone && iFileOpen) ferr = iFile.Flush();
    }
    if (iFileOpen) {
        if (code != RTLS_OK && (aJob->iFlags & F_APPEND)) {
            iFlen = 0;
            iFile.SetSize(iAppendBase);   // drop the partial part
        }
        iFile.Close();
        iFileOpen = EFalse;
    }
    if (code == RTLS_OK && ferr != KErrNone) {
        code = RTLS_E_WRITE;
        if (res) { res->code = code; res->detail = ferr; }
    }
    if (code != RTLS_OK && !(aJob->iFlags & F_APPEND)) {
        TFileName fn;
        fn.Copy(TPtrC8((const TUint8*)aJob->iPath));
        iFs.Delete(fn);   // no partial files
    }
    if (res) {
        aJob->iErr = res->code;
        aJob->iDetail = res->detail;
        aJob->iHttp = res->http_status;
        aJob->iRedirects = res->redirects;
        aJob->iDone = (TInt)res->bytes;
        aJob->iTotal = (TInt)res->total;
        CopyZ(aJob->iMsg, sizeof aJob->iMsg, res->message);
        if (code == RTLS_E_WRITE && ferr != KErrNone) CopyZ(aJob->iMsg, sizeof aJob->iMsg, "cannot write file");
        CopyZ(aJob->iHost, sizeof aJob->iHost, res->host);
        User::Free(res);
    } else {
        aJob->iErr = code;
        CopyZ(aJob->iMsg, sizeof aJob->iMsg, "out of memory");
    }
    // a network-level failure may mean the connection is gone
    if (code == RTLS_E_IO || code == RTLS_E_TIMEOUT || code == RTLS_E_NET) {
        DropConn();
        StopNet();
    }
    aJob->iState = code == RTLS_OK ? ST_DONE : code == RTLS_E_CANCEL ? ST_CANCELLED : ST_FAILED;
    iJob = NULL;
}

static TJob* NextQueued()
{
    TJob* best = NULL;
    g_lock.Wait();
    for (TInt i = 0; i < KMaxJobs; i++) {
        TJob* j = g_jobs[i];
        if (j && j->iState == ST_QUEUED && (!best || j->iHandle < best->iHandle))
            best = j;
    }
    g_lock.Signal();
    return best;
}

static TInt WorkerMain(TAny*)
{
    CTrapCleanup* cleanup = CTrapCleanup::New();
    CWorker* w = new CWorker;
    if (!cleanup || !w) return KErrNoMemory;
    Mem::FillZ(w, sizeof *w);
    TInt err = w->iFs.Connect();
    if (err == KErrNone) err = w->iSs.Connect();
    if (err == KErrNone) err = w->iTimer.CreateLocal();
    w->iCtx = (rtls_ctx*)User::Alloc(rtls_ctx_size());
    w->iFbuf = (TUint8*)User::Alloc(KFileBuf);
    if (err == KErrNone && (!w->iCtx || !w->iFbuf)) err = KErrNoMemory;
    if (err == KErrNone) {
        rtls_init(w->iCtx);
        w->SetupIo();
        TUint32 seed[4] = { User::FastCounter(), Math::Random(), User::TickCount(), (TUint32)w };
        rtls_entropy_add(w->iCtx, seed, sizeof seed);
        LogNum(&w->iFs, "worker up, ctx bytes", (TInt)rtls_ctx_size());
    } else {
        LogNum(NULL, "worker start failed", err);
    }
    for (;;) {
        g_sem.Wait();
        if (g_quit) break;
        TJob* j = NextQueued();
        if (!j) continue;
        if (err != KErrNone) {
            j->iErr = RTLS_E_NOMEM;
            j->iDetail = err;
            CopyZ(j->iMsg, sizeof j->iMsg, "worker could not start");
            j->iState = ST_FAILED;
            continue;
        }
        if (j->iCancel) {
            j->iErr = RTLS_E_CANCEL;
            CopyZ(j->iMsg, sizeof j->iMsg, "cancelled");
            j->iState = ST_CANCELLED;
            continue;
        }
        w->RunJob(j);
    }
    w->DropConn();
    w->StopNet();
    w->iSs.Close();
    w->iTimer.Close();
    w->iFs.Close();
    User::Free(w->iCtx);
    User::Free(w->iFbuf);
    delete w;
    delete cleanup;
    return KErrNone;
}

// ------------------------------------------------------------------ Python

static TInt EnsureInit()
{
    if (g_inited) return KErrNone;
    TInt err = g_sem.CreateLocal(0);
    if (err != KErrNone) return err;
    err = g_lock.CreateLocal();
    if (err != KErrNone) { g_sem.Close(); return err; }
    g_inited = ETrue;
    return KErrNone;
}

static TInt EnsureThread()
{
    if (g_threadUp) {
        TExitType t = g_thread.ExitType();
        if (t == EExitPending) return KErrNone;
        // the worker died (panic?): report it and start a new one
        TExitCategoryName cat = g_thread.ExitCategory();
        TBuf8<64> c8;
        c8.Copy(cat);
        c8.Append(TChar(0));
        Log(NULL, "worker thread ended:");
        Log(NULL, (const char*)c8.Ptr());
        LogNum(NULL, "exit reason", g_thread.ExitReason(), (TInt)t);
        g_thread.Close();
        g_threadUp = EFalse;
        // fail whatever it was running
        for (TInt i = 0; i < KMaxJobs; i++) {
            TJob* j = g_jobs[i];
            if (j && j->iState > ST_QUEUED && j->iState < ST_DONE) {
                j->iErr = RTLS_E_IO;
                CopyZ(j->iMsg, sizeof j->iMsg, "worker thread crashed");
                j->iState = ST_FAILED;
            }
        }
    }
    g_quit = 0;
    TBuf<32> name;
    name.Format(_L("RetroTLS%d"), ++g_threadSeq);
    TInt err = g_thread.Create(name, WorkerMain, KWorkerStack, KWorkerHeapMin, KWorkerHeapMax, NULL, EOwnerProcess);
    if (err != KErrNone) return err;
    g_thread.SetPriority(EPriorityLess);   // keep the UI responsive
    g_thread.Resume();
    g_threadUp = ETrue;
    return KErrNone;
}

static TJob* FindJob(TInt aHandle)
{
    for (TInt i = 0; i < KMaxJobs; i++)
        if (g_jobs[i] && g_jobs[i]->iHandle == aHandle)
            return g_jobs[i];
    return NULL;
}

// Python thread only (the buffers come from its heap)
static void FreeJob(TJob* aJob)
{
    if (!aJob) return;
    User::Free(aJob->iHeaders);
    User::Free(aJob->iBody);
    User::Free(aJob);
}

static PyObject* SymErr(TInt aErr)
{
    return SPyErr_SetFromSymbianOSErr(aErr);
}

static PyObject* QueueJob(char* url, char* path, int iap, char* hdrs, int hlen,
    char* body, int blen, int flags)
{
    if ((TInt)User::StringLength((const TUint8*)url) >= RTLS_URL_MAX) {
        PyErr_SetString(PyExc_ValueError, "URL too long");
        return NULL;
    }
    if ((TInt)User::StringLength((const TUint8*)path) > KMaxFileName) {
        PyErr_SetString(PyExc_ValueError, "path too long");
        return NULL;
    }
    TInt err = EnsureInit();
    if (err != KErrNone) return SymErr(err);
    if (hlen > KMaxHeaders || blen > KMaxBody) {
        PyErr_SetString(PyExc_ValueError, "headers or body too long");
        return NULL;
    }
    TJob* j = (TJob*)User::Alloc(sizeof(TJob));
    if (!j) return PyErr_NoMemory();
    Mem::FillZ(j, sizeof *j);
    if (hlen > 0) {
        j->iHeaders = (char*)User::Alloc(hlen + 1);
        if (!j->iHeaders) { FreeJob(j); return PyErr_NoMemory(); }
        Mem::Copy(j->iHeaders, hdrs, hlen);
        j->iHeaders[hlen] = 0;
    }
    if (blen > 0) {
        j->iBody = (TUint8*)User::Alloc(blen);
        if (!j->iBody) { FreeJob(j); return PyErr_NoMemory(); }
        Mem::Copy(j->iBody, body, blen);
        j->iBodyLen = blen;
    }
    CopyZ(j->iUrl, sizeof j->iUrl, url);
    CopyZ(j->iPath, sizeof j->iPath, path);
    j->iIap = iap;
    j->iFlags = flags;
    j->iTotal = -1;
    j->iState = ST_QUEUED;
    g_lock.Wait();
    TInt slot = -1;
    for (TInt i = 0; i < KMaxJobs && slot < 0; i++)
        if (!g_jobs[i]) slot = i;
    if (slot < 0) {
        // reuse the oldest finished one
        for (TInt i = 0; i < KMaxJobs; i++) {
            TJob* o = g_jobs[i];
            if (o->iState >= ST_DONE && (slot < 0 || o->iHandle < g_jobs[slot]->iHandle))
                slot = i;
        }
        if (slot >= 0) FreeJob(g_jobs[slot]);
    }
    if (slot < 0) {
        g_lock.Signal();
        FreeJob(j);
        PyErr_SetString(PyExc_RuntimeError, "too many downloads at once");
        return NULL;
    }
    j->iHandle = g_nextHandle++;
    g_jobs[slot] = j;
    g_lock.Signal();
    err = EnsureThread();
    if (err != KErrNone) {
        g_lock.Wait();
        g_jobs[slot] = NULL;
        g_lock.Signal();
        FreeJob(j);
        return SymErr(err);
    }
    g_sem.Signal();
    return Py_BuildValue("i", j->iHandle);
}

static PyObject* rt_start(PyObject*, PyObject* args)
{
    char* url;
    char* path;
    int iap = 0;
    if (!PyArg_ParseTuple(args, "ss|i", &url, &path, &iap))
        return NULL;
    return QueueJob(url, path, iap, NULL, 0, NULL, 0, 0);
}

// request(url, path, headers, body[, iap[, flags]])
static PyObject* rt_request(PyObject*, PyObject* args)
{
    char* url;
    char* path;
    char* hdrs;
    int hlen;
    char* body;
    int blen;
    int iap = 0;
    int flags = 0;
    if (!PyArg_ParseTuple(args, "sss#s#|ii", &url, &path, &hdrs, &hlen, &body, &blen,
                          &iap, &flags))
        return NULL;
    return QueueJob(url, path, iap, hdrs, hlen, blen > 0 ? body : NULL, blen, flags);
}

static TJob* ArgJob(PyObject* args)
{
    int h;
    if (!PyArg_ParseTuple(args, "i", &h)) return NULL;
    TJob* j = g_inited ? FindJob(h) : NULL;
    if (!j) PyErr_SetString(PyExc_ValueError, "unknown retrotls handle");
    return j;
}

static PyObject* rt_status(PyObject*, PyObject* args)
{
    TJob* j = ArgJob(args);
    if (!j) return NULL;
    // a dead worker would leave the state stuck: check it here too
    if (j->iState > ST_QUEUED && j->iState < ST_DONE && g_threadUp && g_thread.ExitType() != EExitPending)
        EnsureThread();
    return Py_BuildValue("(iiii)", (int)j->iState, (int)j->iDone, (int)j->iTotal,
        j->iState >= ST_DONE ? (int)j->iErr : 0);
}

static PyObject* rt_info(PyObject*, PyObject* args)
{
    TJob* j = ArgJob(args);
    if (!j) return NULL;
    if (j->iState < ST_DONE)
        return Py_BuildValue("(iiiiss)", 0, 0, 0, 0, "running", "");
    return Py_BuildValue("(iiiiss)", (int)j->iErr, (int)j->iDetail, (int)j->iHttp,
        (int)j->iRedirects, j->iMsg, j->iHost);
}

static PyObject* rt_cancel(PyObject*, PyObject* args)
{
    TJob* j = ArgJob(args);
    if (!j) return NULL;
    j->iCancel = 1;
    Py_INCREF(Py_None);
    return Py_None;
}

// Frees a finished handle (returns 1), or cancels a queued/running one
// (returns 0: call again once status() says it has finished).
static PyObject* rt_close(PyObject*, PyObject* args)
{
    TJob* j = ArgJob(args);
    if (!j) return NULL;
    if (j->iState < ST_DONE) {
        j->iCancel = 1;
        return Py_BuildValue("i", 0);
    }
    g_lock.Wait();
    for (TInt i = 0; i < KMaxJobs; i++)
        if (g_jobs[i] == j) g_jobs[i] = NULL;
    g_lock.Signal();
    FreeJob(j);
    return Py_BuildValue("i", 1);
}

static PyObject* rt_set_log(PyObject*, PyObject* args)
{
    char* p;
    if (!PyArg_ParseTuple(args, "s", &p)) return NULL;
    TInt err = EnsureInit();
    if (err != KErrNone) return SymErr(err);
    g_lock.Wait();
    g_logPath.Copy(TPtrC8((const TUint8*)p).Left(KMaxFileName));
    g_lock.Signal();
    Py_INCREF(Py_None);
    return Py_None;
}

static PyObject* rt_log_line(PyObject*, PyObject* args)
{
    char* p;
    if (!PyArg_ParseTuple(args, "s", &p)) return NULL;
    TInt err = EnsureInit();
    if (err != KErrNone) return SymErr(err);
    Log(NULL, p);
    Py_INCREF(Py_None);
    return Py_None;
}

static PyObject* rt_log(PyObject*, PyObject*)
{
    if (EnsureInit() != KErrNone) return Py_BuildValue("s", "");
    g_lock.Wait();
    PyObject* r = Py_BuildValue("s#", g_log, g_loglen);
    g_lock.Signal();
    return r;
}

static PyObject* rt_version(PyObject*, PyObject*)
{
    TBuf8<120> v;
    v.Copy(_L8("RetroTLS " RTLS_VERSION " (BearSSL 0.6, TLS 1.2, built "));
    v.Append(TPtrC8((const TUint8*)rtls_build_date));
    v.Append(_L8(", "));
    v.AppendNum((TInt)rtls_tas_num);
    v.Append(_L8(" roots)"));
    return Py_BuildValue("s#", (const char*)v.Ptr(), v.Length());
}

static PyObject* rt_shutdown(PyObject*, PyObject*)
{
    if (g_inited && g_threadUp) {
        g_quit = 1;
        for (TInt i = 0; i < KMaxJobs; i++)
            if (g_jobs[i]) g_jobs[i]->iCancel = 1;
        TRequestStatus st;
        g_thread.Logon(st);
        g_sem.Signal();
        if (st == KRequestPending) {
            RTimer t;
            if (t.CreateLocal() == KErrNone) {
                TRequestStatus ts;
                t.After(ts, 10000000);
                User::WaitForRequest(st, ts);
                if (st == KRequestPending) {
                    g_thread.LogonCancel(st);
                    User::WaitForRequest(st);
                } else {
                    t.Cancel();
                    User::WaitForRequest(ts);
                }
                t.Close();
            } else {
                User::WaitForRequest(st);
            }
        }
        g_thread.Close();
        g_threadUp = EFalse;
    }
    Py_INCREF(Py_None);
    return Py_None;
}

#include "jparse.inc"

static const PyMethodDef retrotls_methods[] = {
    {"start", (PyCFunction)rt_start, METH_VARARGS, NULL},
    {"request", (PyCFunction)rt_request, METH_VARARGS, NULL},
    {"status", (PyCFunction)rt_status, METH_VARARGS, NULL},
    {"info", (PyCFunction)rt_info, METH_VARARGS, NULL},
    {"cancel", (PyCFunction)rt_cancel, METH_VARARGS, NULL},
    {"close", (PyCFunction)rt_close, METH_VARARGS, NULL},
    {"set_log", (PyCFunction)rt_set_log, METH_VARARGS, NULL},
    {"log_line", (PyCFunction)rt_log_line, METH_VARARGS, NULL},
    {"log", (PyCFunction)rt_log, METH_VARARGS, NULL},
    {"version", (PyCFunction)rt_version, METH_VARARGS, NULL},
    {"shutdown", (PyCFunction)rt_shutdown, METH_VARARGS, NULL},
    {"jloads", (PyCFunction)rt_jloads, METH_VARARGS, NULL},
    {NULL, NULL, 0, NULL}
};

extern "C" {
DL_EXPORT(void) initretrotls(void)
{
    PyObject* m = Py_InitModule("retrotls", (PyMethodDef*)retrotls_methods);
    if (!m) return;
    PyModule_AddIntConstant(m, "QUEUED", ST_QUEUED);
    PyModule_AddIntConstant(m, "CONNECTING", ST_CONNECTING);
    PyModule_AddIntConstant(m, "TLS", ST_TLS);
    PyModule_AddIntConstant(m, "WAITING", ST_WAITING);
    PyModule_AddIntConstant(m, "BODY", ST_BODY);
    PyModule_AddIntConstant(m, "DONE", ST_DONE);
    PyModule_AddIntConstant(m, "FAILED", ST_FAILED);
    PyModule_AddIntConstant(m, "CANCELLED", ST_CANCELLED);
    PyModule_AddIntConstant(m, "APPEND", F_APPEND);
    PyModule_AddIntConstant(m, "E_URL", RTLS_E_URL);
    PyModule_AddIntConstant(m, "E_DNS", RTLS_E_DNS);
    PyModule_AddIntConstant(m, "E_CONNECT", RTLS_E_CONNECT);
    PyModule_AddIntConstant(m, "E_TLS", RTLS_E_TLS);
    PyModule_AddIntConstant(m, "E_HTTP", RTLS_E_HTTP);
    PyModule_AddIntConstant(m, "E_PROTO", RTLS_E_PROTO);
    PyModule_AddIntConstant(m, "E_REDIRECTS", RTLS_E_REDIRECTS);
    PyModule_AddIntConstant(m, "E_IO", RTLS_E_IO);
    PyModule_AddIntConstant(m, "E_WRITE", RTLS_E_WRITE);
    PyModule_AddIntConstant(m, "E_CANCEL", RTLS_E_CANCEL);
    PyModule_AddIntConstant(m, "E_NOMEM", RTLS_E_NOMEM);
    PyModule_AddIntConstant(m, "E_TIMEOUT", RTLS_E_TIMEOUT);
    PyModule_AddIntConstant(m, "E_SHORT", RTLS_E_SHORT);
    PyModule_AddIntConstant(m, "E_NET", RTLS_E_NET);
}
}
