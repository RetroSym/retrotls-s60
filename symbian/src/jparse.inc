// jparse.inc: native JSON reader for retrotls.jloads(bytes) (0.3.0).
// Recursive descent into dict / list / unicode / int / float / bool / None,
// like rjson.loads. Strings are always unicode. Depth is capped, so the
// small Symbian stack is safe. Any error raises ValueError; the Python
// caller then falls back to the pure-Python reader.

#define JP_MAX_DEPTH 100

struct TJp {
    const char* p;
    const char* e;
};

static PyObject* JpValue(TJp* j, int depth);

static void JpWs(TJp* j)
{
    while (j->p < j->e && (*j->p == ' ' || *j->p == '\t' || *j->p == '\r' || *j->p == '\n')) j->p++;
}

static PyObject* JpFail(const char* m)
{
    PyErr_SetString(PyExc_ValueError, m);
    return NULL;
}

static int JpHex(const char* p, const char* e, unsigned* out)
{
    unsigned v = 0;
    if (e - p < 4) return 0;
    for (int i = 0; i < 4; i++) {
        char c = p[i];
        v <<= 4;
        if (c >= '0' && c <= '9') v |= (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') v |= (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= (unsigned)(c - 'A' + 10);
        else return 0;
    }
    *out = v;
    return 1;
}

// j->p is just after the opening quote.
static PyObject* JpString(TJp* j)
{
    const char* s = j->p;
    const char* q = s;
    int esc = 0;
    while (q < j->e && *q != '"') {
        if (*q == '\\') { esc = 1; q++; if (q >= j->e) break; }
        q++;
    }
    if (q >= j->e) return JpFail("unterminated string");
    j->p = q + 1;
    if (!esc)
        return PyUnicode_DecodeUTF8(s, (int)(q - s), "replace");
    // with escapes: unescape into a UTF-8 buffer, then decode
    char* buf = (char*)PyMem_Malloc((size_t)(q - s) + 8);
    if (!buf) return PyErr_NoMemory();
    char* o = buf;
    const char* r = s;
    while (r < q) {
        if (*r != '\\') { *o++ = *r++; continue; }
        r++;
        char c = *r++;
        switch (c) {
        case '"': *o++ = '"'; break;
        case '\\': *o++ = '\\'; break;
        case '/': *o++ = '/'; break;
        case 'b': *o++ = '\b'; break;
        case 'f': *o++ = '\f'; break;
        case 'n': *o++ = '\n'; break;
        case 'r': *o++ = '\r'; break;
        case 't': *o++ = '\t'; break;
        case 'u': {
            unsigned a, b, cp;
            if (!JpHex(r, q, &a)) { PyMem_Free(buf); return JpFail("bad \\u escape"); }
            r += 4;
            cp = a;
            if (a >= 0xD800 && a <= 0xDBFF && q - r >= 6 && r[0] == '\\' && r[1] == 'u'
                && JpHex(r + 2, q, &b) && b >= 0xDC00 && b <= 0xDFFF) {
                cp = 0x10000 + ((a - 0xD800) << 10) + (b - 0xDC00);
                r += 6;
            }
            if (cp < 0x80) *o++ = (char)cp;
            else if (cp < 0x800) { *o++ = (char)(0xC0 | (cp >> 6)); *o++ = (char)(0x80 | (cp & 0x3F)); }
            else if (cp < 0x10000) {
                *o++ = (char)(0xE0 | (cp >> 12)); *o++ = (char)(0x80 | ((cp >> 6) & 0x3F));
                *o++ = (char)(0x80 | (cp & 0x3F));
            } else {
                *o++ = (char)(0xF0 | (cp >> 18)); *o++ = (char)(0x80 | ((cp >> 12) & 0x3F));
                *o++ = (char)(0x80 | ((cp >> 6) & 0x3F)); *o++ = (char)(0x80 | (cp & 0x3F));
            }
            break;
        }
        default: PyMem_Free(buf); return JpFail("bad escape");
        }
    }
    PyObject* u = PyUnicode_DecodeUTF8(buf, (int)(o - buf), "replace");
    PyMem_Free(buf);
    return u;
}

static PyObject* JpNumber(TJp* j)
{
    const char* s = j->p;
    const char* q = s;
    int isf = 0;
    if (q < j->e && *q == '-') q++;
    while (q < j->e && *q >= '0' && *q <= '9') q++;
    if (q < j->e && *q == '.') { isf = 1; q++; while (q < j->e && *q >= '0' && *q <= '9') q++; }
    if (q < j->e && (*q == 'e' || *q == 'E')) {
        isf = 1; q++;
        if (q < j->e && (*q == '+' || *q == '-')) q++;
        while (q < j->e && *q >= '0' && *q <= '9') q++;
    }
    int n = (int)(q - s);
    if (n <= 0 || n > 60) return JpFail("bad number");
    char tmp[64];
    for (int i = 0; i < n; i++) tmp[i] = s[i];
    tmp[n] = 0;
    j->p = q;
    if (isf) {
        PyObject* t = PyString_FromString(tmp);
        if (!t) return NULL;
        PyObject* f = PyFloat_FromString(t, NULL);
        Py_DECREF(t);
        return f;
    }
    if (n <= 9) {
        long v = 0;
        int i = (tmp[0] == '-') ? 1 : 0;
        for (; i < n; i++) v = v * 10 + (tmp[i] - '0');
        return PyInt_FromLong(tmp[0] == '-' ? -v : v);
    }
    return PyLong_FromString(tmp, NULL, 10);
}

static PyObject* JpValue(TJp* j, int depth)
{
    if (depth > JP_MAX_DEPTH) return JpFail("too deep");
    JpWs(j);
    if (j->p >= j->e) return JpFail("unexpected end");
    char c = *j->p;
    if (c == '"') { j->p++; return JpString(j); }
    if (c == '{') {
        j->p++;
        PyObject* d = PyDict_New();
        if (!d) return NULL;
        JpWs(j);
        if (j->p < j->e && *j->p == '}') { j->p++; return d; }
        for (;;) {
            JpWs(j);
            if (j->p >= j->e || *j->p != '"') { Py_DECREF(d); return JpFail("key expected"); }
            j->p++;
            PyObject* k = JpString(j);
            if (!k) { Py_DECREF(d); return NULL; }
            JpWs(j);
            if (j->p >= j->e || *j->p != ':') { Py_DECREF(k); Py_DECREF(d); return JpFail("':' expected"); }
            j->p++;
            PyObject* v = JpValue(j, depth + 1);
            if (!v) { Py_DECREF(k); Py_DECREF(d); return NULL; }
            int rc = PyDict_SetItem(d, k, v);
            Py_DECREF(k);
            Py_DECREF(v);
            if (rc != 0) { Py_DECREF(d); return NULL; }
            JpWs(j);
            if (j->p < j->e && *j->p == ',') { j->p++; continue; }
            if (j->p < j->e && *j->p == '}') { j->p++; return d; }
            Py_DECREF(d);
            return JpFail("',' or '}' expected");
        }
    }
    if (c == '[') {
        j->p++;
        PyObject* l = PyList_New(0);
        if (!l) return NULL;
        JpWs(j);
        if (j->p < j->e && *j->p == ']') { j->p++; return l; }
        for (;;) {
            PyObject* v = JpValue(j, depth + 1);
            if (!v) { Py_DECREF(l); return NULL; }
            int rc = PyList_Append(l, v);
            Py_DECREF(v);
            if (rc != 0) { Py_DECREF(l); return NULL; }
            JpWs(j);
            if (j->p < j->e && *j->p == ',') { j->p++; continue; }
            if (j->p < j->e && *j->p == ']') { j->p++; return l; }
            Py_DECREF(l);
            return JpFail("',' or ']' expected");
        }
    }
    if (c == '-' || (c >= '0' && c <= '9')) return JpNumber(j);
    if (j->e - j->p >= 4 && j->p[0] == 't' && j->p[1] == 'r' && j->p[2] == 'u' && j->p[3] == 'e') {
        j->p += 4; Py_INCREF(Py_True); return Py_True;
    }
    if (j->e - j->p >= 5 && j->p[0] == 'f' && j->p[1] == 'a' && j->p[2] == 'l' && j->p[3] == 's' && j->p[4] == 'e') {
        j->p += 5; Py_INCREF(Py_False); return Py_False;
    }
    if (j->e - j->p >= 4 && j->p[0] == 'n' && j->p[1] == 'u' && j->p[2] == 'l' && j->p[3] == 'l') {
        j->p += 4; Py_INCREF(Py_None); return Py_None;
    }
    return JpFail("unexpected character");
}

// jloads(data) -> object. data: str (UTF-8 bytes).
static PyObject* rt_jloads(PyObject* /*self*/, PyObject* args)
{
    const char* data;
    int len;
    if (!PyArg_ParseTuple(args, "s#", &data, &len)) return NULL;
    TJp j;
    j.p = data;
    j.e = data + len;
    PyObject* v = JpValue(&j, 0);
    if (!v) return NULL;
    JpWs(&j);
    if (j.p != j.e) { Py_DECREF(v); return JpFail("trailing data"); }
    return v;
}
